// Replay custom VFS responses through a mounted share on both servers.
package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type contextualErrorBackend struct{}

func (contextualErrorBackend) Open(ctx context.Context, opts vfs.OpenOptions) (vfs.Handle, error) {
	var cause error
	switch opts.Path {
	case "transceive":
		pipes := vfs.NewPipeBackend()
		var calls byte
		pipes.Register(opts.Path, func(input []byte) []byte {
			calls++
			if bytes.Equal(input, []byte{0}) {
				return nil
			}
			return append(append([]byte{calls}, input...), 0xa5)
		})
		return pipes.Open(ctx, opts)
	case "write-results":
		return &portWriteResultHandle{file: []byte("........\x00"), returnZero: true, failAfterPrefix: true}, nil
	case "byte-names":
		return portByteDirectoryHandle{}, nil
	case "read-status":
		return portReadStatusHandle{}, nil
	case "native-network-path":
		cause = syscall.Errno(53)
	case "unrelated-hresult":
		cause = errors.New("application error")
	case "native-missing", "io-native-missing":
		cause = syscall.ENOENT
	case "native-collision":
		cause = syscall.EEXIST
	case "native-permission-closed":
		cause = errors.Join(os.ErrClosed, syscall.EACCES)
	case "native-missing-collision":
		cause = errors.Join(syscall.EEXIST, syscall.ENOENT)
	case "missing", "missing-directory":
		cause = fs.ErrNotExist
	case "exists":
		cause = fs.ErrExist
	case "native-exists", "wrapped-native-exists", "denied-native-exists", "missing-native-exists":
		file, err := os.CreateTemp("", "smb-existing-*")
		if err != nil {
			return nil, err
		}
		defer os.Remove(file.Name())
		if err := file.Close(); err != nil {
			return nil, err
		}
		reopened, err := os.OpenFile(file.Name(), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err == nil {
			reopened.Close()
			return nil, errors.New("exclusive creation unexpectedly replaced the existing file")
		}
		switch opts.Path {
		case "native-exists":
			return nil, err
		case "wrapped-native-exists":
			cause = err
		case "denied-native-exists":
			cause = errors.Join(fs.ErrPermission, err)
		case "missing-native-exists":
			cause = errors.Join(err, fs.ErrNotExist)
		}
	case "permission":
		cause = fs.ErrPermission
	case "closed":
		cause = os.ErrClosed
	case "eof":
		cause = io.EOF
	case "multiple-missing":
		cause = errors.Join(io.EOF, errors.Join(fs.ErrExist, fs.ErrNotExist))
	case "multiple-denied":
		cause = errors.Join(os.ErrClosed, fs.ErrPermission)
	case "multiple-closed":
		cause = errors.Join(io.EOF, os.ErrClosed)
	default:
		cause = errors.New("backend unavailable")
	}
	return nil, &fs.PathError{Op: "open", Path: opts.Path, Err: fmt.Errorf("storage: %w", cause)}
}

type portByteDirectoryHandle struct{ vfs.Handle }

func (portByteDirectoryHandle) Stat(context.Context) (vfs.FileInfo, error) {
	return vfs.FileInfo{Name: "byte-names", IsDir: true}, nil
}

func (portByteDirectoryHandle) Close(context.Context) error { return nil }

func (portByteDirectoryHandle) Enumerate(context.Context, string) iter.Seq2[vfs.FileInfo, error] {
	return func(yield func(vfs.FileInfo, error) bool) {
		for _, name := range []string{"\xe2\x82A水🌲", "文🌲"} {
			if !yield(vfs.FileInfo{Name: name}, nil) {
				return
			}
		}
	}
}

// An EOF can arrive alongside a storage error, with or without final data.
type portReadStatusHandle struct{ vfs.Handle }

func (portReadStatusHandle) Stat(context.Context) (vfs.FileInfo, error) {
	return vfs.FileInfo{Name: "read-status", Size: 2}, nil
}

func (portReadStatusHandle) Close(context.Context) error { return nil }

func (portReadStatusHandle) Read(_ context.Context, offset int64, p []byte) (int, error) {
	err := fmt.Errorf("storage: %w", errors.Join(fs.ErrNotExist, io.EOF))
	switch offset {
	case 0:
		return copy(p, "ab"), err
	case 2:
		return 0, err
	case 4:
		return copy(p, "xy"), fs.ErrNotExist
	default:
		return 0, fs.ErrNotExist
	}
}

func openBackendFixture(t *testing.T, backend vfs.Backend) (uint64, uint32, func([]byte, uint64, uint32) []byte) {
	t.Helper()
	client, peer := newPipeConns()
	t.Cleanup(func() { client.Close() })
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serveOn(newTestServer(backend), peer))
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	tree := treeConnect(t, fc, session)
	send := func(req []byte, id uint64, status uint32) []byte {
		t.Helper()
		binary.LittleEndian.PutUint64(req[24:], id)
		mustWrite(t, fc, req)
		h, reply := readReply(t, fc)
		if h.Status != status || h.MessageId != id || h.Command != binary.LittleEndian.Uint16(req[12:]) {
			t.Fatalf("command %d: status %#x message %d, want %#x message %d", h.Command, h.Status, h.MessageId, status, id)
		}
		return reply[wire.HeaderSize:]
	}
	return session, tree, send
}

func TestPortWrappedBackendStatus(t *testing.T) {
	session, tree, send := openBackendFixture(t, contextualErrorBackend{})
	for i, tc := range []struct {
		path   string
		status uint32
	}{
		{"native-exists", wire.StatusObjectNameCollision},
		{"wrapped-native-exists", wire.StatusObjectNameCollision},
		{"denied-native-exists", wire.StatusObjectNameCollision},
		{"missing-native-exists", wire.StatusObjectNameNotFound},
	} {
		body := send(buildCreate(session, tree, tc.path, wire.FileCreate), uint64(i+3), tc.status)
		if !bytes.Equal(body, []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("CREATE %s: error body %x", tc.path, body)
		}
	}
	for i, tc := range []struct {
		path   string
		status uint32
	}{
		{"missing", wire.StatusObjectNameNotFound},
		{"missing-directory", wire.StatusObjectNameNotFound},
		{"exists", wire.StatusObjectNameCollision},
		{"permission", wire.StatusAccessDenied},
		{"closed", wire.StatusInvalidHandle},
		{"eof", wire.StatusEndOfFile},
		{"multiple-missing", wire.StatusObjectNameNotFound},
		{"multiple-denied", wire.StatusAccessDenied},
		{"multiple-closed", wire.StatusInvalidHandle},
		{"unknown", wire.StatusAccessDenied},
	} {
		send(buildCreate(session, tree, tc.path, wire.FileOpen), uint64(i+7), tc.status)
	}

	netPathStatus := uint32(wire.StatusAccessDenied)
	if runtime.GOOS == "windows" {
		netPathStatus = wire.StatusObjectNameNotFound
	}
	for i, tc := range []struct {
		path   string
		status uint32
	}{
		{"native-missing", wire.StatusObjectNameNotFound},
		{"io-native-missing", wire.StatusObjectNameNotFound},
		{"native-collision", wire.StatusObjectNameCollision},
		{"native-permission-closed", wire.StatusAccessDenied},
		{"native-missing-collision", wire.StatusObjectNameNotFound},
		{"native-network-path", netPathStatus},
		{"unrelated-hresult", wire.StatusAccessDenied},
	} {
		body := send(buildCreate(session, tree, tc.path, wire.FileOpen), uint64(i+40), tc.status)
		if !bytes.Equal(body, []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("CREATE %s: error body %x", tc.path, body)
		}
	}

	opened := send(buildCreate(session, tree, "read-status", wire.FileOpen), 20, wire.StatusSuccess)
	var fid [16]byte
	copy(fid[:], opened[64:80])
	data := send(buildRead(session, tree, fid, 0, 8), 21, wire.StatusSuccess)
	if !bytes.Equal(data[16:], []byte("ab")) || binary.LittleEndian.Uint32(data[4:]) != 2 {
		t.Fatalf("final read data: %x", data)
	}
	send(buildRead(session, tree, fid, 2, 8), 22, wire.StatusEndOfFile)
	send(buildRead(session, tree, fid, 3, 8), 23, wire.StatusObjectNameNotFound)
	failed := send(buildRead(session, tree, fid, 4, 8), 24, wire.StatusObjectNameNotFound)
	if len(failed) != 8 || binary.LittleEndian.Uint32(failed[4:]) != 0 {
		t.Fatalf("failed READ returned data: %x", failed)
	}
	send(buildClose(session, tree, fid), 25, wire.StatusSuccess)
}

func TestPortBackendDirectoryNames(t *testing.T) {
	session, tree, send := openBackendFixture(t, contextualErrorBackend{})
	req := buildCreate(session, tree, "byte-names", wire.FileOpen)
	endian := binary.LittleEndian
	endian.PutUint32(req[wire.HeaderSize+40:], wire.FileDirectoryFile)
	fid := [16]byte(send(req, 3, wire.StatusSuccess)[64:80])
	messageID := uint64(4)
	for _, format := range []struct {
		class byte
		fixed int
	}{
		{wire.FileDirectoryInformation, wire.FileDirInfoMinSize},
		{wire.FileIdBothDirectoryInformation, wire.FileIdBothDirInfoMinSize},
	} {
		// The first name uses ten backend bytes, including the incomplete UTF-8 prefix.
		threshold := format.fixed + 2*10
		managed := os.Getenv("SMB_FIXTURE_SERVER") == "managed"
		if managed {
			threshold = format.fixed + 12 // Two replacement characters, A, 水, and the surrogate pair for 🌲.
		}
		for _, page := range []struct{ budget, entries int }{{threshold - 1, 0}, {threshold, 1}, {4096, 2}} {
			req := buildQueryDirectory(session, tree, fid, "*")
			req[66], req[67] = format.class, wire.QueryDirRestartScans
			endian.PutUint32(req[92:], uint32(page.budget))
			status := uint32(wire.StatusSuccess)
			if page.entries == 0 {
				status = wire.StatusNoMoreFiles
				if managed {
					status = wire.StatusBufferTooSmall
				}
			}
			body := send(req, messageID, status)
			messageID++
			if page.entries == 0 {
				continue
			}
			names := [][]byte{{0xfd, 0xff, 0xfd, 0xff, 0x41, 0, 0x34, 0x6c, 0x32, 0xf3}, {0x87, 0x65, 0x32, 0xf3}}
			if managed {
				names = [][]byte{{0xfd, 0xff, 0xfd, 0xff, 0x41, 0, 0x34, 0x6c, 0x3c, 0xd8, 0x32, 0xdf}, {0x87, 0x65, 0x3c, 0xd8, 0x32, 0xdf}}
			}
			if len(body) < 8 || endian.Uint16(body) != 9 || endian.Uint16(body[2:]) != 72 || int(endian.Uint32(body[4:])) != len(body)-8 {
				t.Fatalf("class %#x budget %d: directory output offset or length differs (%x)", format.class, page.budget, body)
			}
			records := body[8:]
			for i, name := range names[:page.entries] {
				end := format.fixed + len(name)
				size := (end + 7) &^ 7
				next := size
				if i+1 == page.entries {
					next = 0
					if managed && size > len(records) {
						size = end
					}
				}
				if size < end || len(records) < size || int(endian.Uint32(records)) != next || int(endian.Uint32(records[60:])) != len(name) ||
					!bytes.Equal(records[format.fixed:end], name) || !bytes.Equal(records[end:size], make([]byte, size-end)) {
					t.Fatalf("class %#x budget %d: record %d name, length, next offset or padding differs (%x)", format.class, page.budget, i, records)
				}
				records = records[size:]
			}
			if len(records) != 0 {
				t.Fatalf("class %#x budget %d: %d extra bytes", format.class, page.budget, len(records))
			}
		}
	}
	send(buildClose(session, tree, fid), messageID, wire.StatusSuccess)
}

type portWriteResultHandle struct {
	vfs.Handle
	file                        []byte // Eight data bytes and a callback counter.
	returnZero, failAfterPrefix bool
}

func (h *portWriteResultHandle) Stat(context.Context) (vfs.FileInfo, error) {
	h.file[8]++
	return vfs.FileInfo{Name: "write-results", Size: int64(len(h.file))}, nil
}

func (h *portWriteResultHandle) Write(_ context.Context, offset int64, p []byte) (int, error) {
	h.file[8]++
	switch {
	case offset == 2 && h.returnZero:
		h.returnZero = false
		return 0, nil
	case offset == 4 && h.failAfterPrefix:
		h.failAfterPrefix = false
		h.file[4] = p[0]
		return 1, fmt.Errorf("storage write failed: %w", errors.Join(io.EOF, fs.ErrNotExist))
	case offset == 5 && len(p) > 1:
		h.file[5] = p[0]
		return 1, &os.PathError{Op: "write", Path: "write-results", Err: syscall.ENOSPC}
	case offset == 6:
		return 0, io.EOF
	case offset == 0:
		p = p[:min(2, len(p))]
	}
	return copy(h.file[offset:], p), nil
}

func (h *portWriteResultHandle) Read(_ context.Context, offset int64, p []byte) (int, error) {
	h.file[8]++
	return copy(p, h.file[offset:]), nil
}

func (h *portWriteResultHandle) Close(context.Context) error {
	h.file[8]++
	return nil
}

func TestPortBackendWriteAndFlush(t *testing.T) {
	session, tree, send := openBackendFixture(t, contextualErrorBackend{})
	fid := [16]byte(send(buildCreate(session, tree, "write-results", wire.FileOpen), 3, wire.StatusSuccess)[64:80])
	id := uint64(4)
	exchange := func(request []byte, status uint32) []byte {
		t.Helper()
		body := send(request, id, status)
		id++
		return body
	}
	write := func(offset uint64, data string, status uint32, count uint32) {
		t.Helper()
		req := buildWrite(session, tree, fid, offset, []byte(data))
		if len(data) == 0 {
			req = append(req, 0) // Keep the unused Buffer byte for StructureSize 49.
		}
		got := exchange(req, status)
		want := []byte{9, 0, 0, 0, 0, 0, 0, 0}
		if status == wire.StatusSuccess {
			want = make([]byte, 16)
			want[0] = 17
			binary.LittleEndian.PutUint32(want[4:], count)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("WRITE offset %d payload %q: %x, want %x", offset, data, got, want)
		}
	}
	flush := func() {
		t.Helper()
		h := wire.NewHeader(wire.CmdFlush)
		h.SessionId, h.TreeId, h.Credit = session, tree, 1
		body := make([]byte, 24)
		body[0] = 24
		copy(body[8:], fid[:])
		if got := exchange(append(h.Append(nil), body...), wire.StatusSuccess); !bytes.Equal(got, []byte{4, 0, 0, 0}) {
			t.Fatalf("FLUSH: %x", got)
		}
	}
	read := func(data string, calls byte) {
		t.Helper()
		got := exchange(buildRead(session, tree, fid, 0, 9), wire.StatusSuccess)
		if len(got) != 25 || binary.LittleEndian.Uint32(got[4:]) != 9 || !bytes.Equal(got[16:], append([]byte(data), calls)) {
			t.Fatalf("READ: %x, want %q and %d callbacks", got, data, calls)
		}
	}
	write(0, "ABcd", wire.StatusSuccess, 2)
	flush()
	read("AB......", 3)
	write(2, "CD", wire.StatusSuccess, 0)
	write(7, "", wire.StatusSuccess, 0)
	write(4, "efg", wire.StatusObjectNameNotFound, 0)
	flush()
	read("AB..e...", 7)
	write(2, "CD", wire.StatusSuccess, 2)
	write(4, "EFG", wire.StatusSuccess, 3)
	write(6, "g", wire.StatusEndOfFile, 0)
	read("ABCDEFG.", 11)
	diskFullStatus := uint32(wire.StatusAccessDenied)
	if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
		diskFullStatus = 0xc000007f // STATUS_DISK_FULL
	}
	write(5, "xy", diskFullStatus, 0)
	flush()
	read("ABCDExG.", 13)
	write(5, "F", wire.StatusSuccess, 1)
	read("ABCDEFG.", 15)
	exchange(buildClose(session, tree, fid), wire.StatusSuccess)
}

func TestPortPipeTransceiveLimits(t *testing.T) {
	session, tree, send := openBackendFixture(t, contextualErrorBackend{})
	fid := [16]byte(send(buildCreate(session, tree, "transceive", wire.FileOpen), 3, wire.StatusSuccess)[64:80])
	endian := binary.LittleEndian
	messageID := uint64(4)
	input := []byte{0x31, 0, 0xfe}
	for _, tc := range []struct {
		limit         uint32
		input, output []byte
	}{
		{0, input, []byte{1, 0x31, 0, 0xfe, 0xa5}},
		{4, input, []byte{2, 0x31, 0, 0xfe, 0xa5}},
		{5, input, []byte{3, 0x31, 0, 0xfe, 0xa5}},
		{6, input, []byte{4, 0x31, 0, 0xfe, 0xa5}},
		{4096, []byte{0}, nil}, // A successful transaction can have an empty output buffer.
		{2, nil, []byte{6, 0xa5}},
	} {
		hdr := wire.NewHeader(wire.CmdIoctl)
		hdr.SessionId, hdr.TreeId, hdr.Credit = session, tree, 1
		body := make([]byte, 56+max(1, len(tc.input)))
		endian.PutUint16(body, 57)
		endian.PutUint32(body[4:], wire.FSCTLPipeTransceive)
		copy(body[8:24], fid[:])
		if len(tc.input) > 0 {
			endian.PutUint32(body[24:], wire.HeaderSize+56)
			endian.PutUint32(body[28:], uint32(len(tc.input)))
			copy(body[56:], tc.input)
		}
		endian.PutUint32(body[44:], tc.limit) // MaxOutputResponse
		endian.PutUint32(body[48:], 1)        // SMB2_0_IOCTL_IS_FSCTL
		got := send(append(hdr.Append(nil), body...), messageID, wire.StatusSuccess)
		// The pinned parser propagates MaxOutputResponse to the response flags.
		want := wire.IoctlResponseAppend(nil, wire.FSCTLPipeTransceive, fid, nil, tc.output, tc.limit)
		if !bytes.Equal(got, want) {
			t.Fatalf("PIPE_TRANSCEIVE limit %d input %x: got %x, want %x", tc.limit, tc.input, got, want)
		}
		messageID++
		got = send(buildRead(session, tree, fid, 0, 8), messageID, wire.StatusEndOfFile)
		if !bytes.Equal(got, []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("READ after PIPE_TRANSCEIVE limit %d: %x", tc.limit, got)
		}
		messageID++
	}
	send(buildClose(session, tree, fid), messageID, wire.StatusSuccess)
}
