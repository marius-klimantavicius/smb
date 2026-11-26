package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type portCloseFailureBackend struct{ *memBackend }

func (b portCloseFailureBackend) Open(ctx context.Context, opts vfs.OpenOptions) (vfs.Handle, error) {
	h, err := b.memBackend.Open(ctx, opts)
	if err != nil || opts.Disposition != wire.FileCreate {
		return h, err
	}
	return &portCloseFailureHandle{Handle: h, path: opts.Path}, nil
}

func (b portCloseFailureBackend) Remove(ctx context.Context, path string) error {
	if strings.Contains(path, "remove") {
		return fs.ErrPermission
	}
	return b.memBackend.Remove(ctx, path)
}

type portCloseFailureHandle struct {
	vfs.Handle
	path                  string
	statCalls, closeCalls int
}

func (h *portCloseFailureHandle) Stat(ctx context.Context) (vfs.FileInfo, error) {
	h.statCalls++
	if (h.statCalls == 1 && strings.HasPrefix(h.path, "open-stat")) || (h.statCalls == 2 && strings.Contains(h.path, "stat")) {
		return vfs.FileInfo{}, fs.ErrNotExist
	}
	return h.Handle.Stat(ctx)
}

func (h *portCloseFailureHandle) Close(ctx context.Context) error {
	h.closeCalls++
	// Record the callback in the shared file for the observer handle.
	if _, err := h.Handle.Write(ctx, 4, []byte{byte(h.closeCalls)}); err != nil {
		return err
	}
	if h.closeCalls == 1 && strings.Contains(h.path, "close") {
		return fs.ErrExist
	}
	return h.Handle.Close(ctx)
}

func TestPortCreateStatFailure(t *testing.T) {
	session, tree, send := openBackendFixture(t, portCloseFailureBackend{newMemBackend()})
	for index, name := range []string{"open-stat", "open-stat-close"} {
		first := uint64(3 + 4*index)
		request := buildCreate(session, tree, name, wire.FileCreate)
		binary.LittleEndian.PutUint32(request[wire.HeaderSize+40:], wire.FileDeleteOnClose)
		reply := send(request, first, wire.StatusObjectNameNotFound)
		if !bytes.Equal(reply, []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("%s: CREATE error body %x", name, reply)
		}
		// The backend created the entry. Stat failed before the server registered a file ID
		// or delete-on-close, and Close recorded its callback before returning.
		reply = send(buildCreate(session, tree, name, wire.FileOpen), first+1, wire.StatusSuccess)
		id := [16]byte(reply[64:80])
		if n := binary.LittleEndian.Uint32(id[12:]); n != uint32(index+1) {
			t.Fatalf("%s: next file counter %d, want %d", name, n, index+1)
		}
		reply = send(buildRead(session, tree, id, 4, 1), first+2, wire.StatusSuccess)
		if len(reply) != 17 || reply[16] != 1 {
			t.Fatalf("%s: expected one Close callback, read %x", name, reply)
		}
		send(buildClose(session, tree, id), first+3, wire.StatusSuccess)
	}
}

func TestPortBackendCloseErrors(t *testing.T) {
	client, peer := newPipeConns()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	defer serveOn(newTestServer(portCloseFailureBackend{newMemBackend()}), peer)()
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	tree := treeConnect(t, fc, session)
	messageID := uint64(3)
	for _, tc := range []struct {
		name                                   string
		firstStatus, retryStatus, reopenStatus uint32
	}{
		{"stat", wire.StatusSuccess, wire.StatusInvalidHandle, wire.StatusObjectNameNotFound},
		{"close", wire.StatusObjectNameCollision, wire.StatusSuccess, wire.StatusObjectNameNotFound},
		{"stat-close", wire.StatusSuccess, wire.StatusInvalidHandle, wire.StatusObjectNameNotFound},
		{"remove", wire.StatusAccessDenied, wire.StatusInvalidHandle, wire.StatusSuccess},
		{"close-remove", wire.StatusObjectNameCollision, wire.StatusAccessDenied, wire.StatusSuccess},
		{"stat-close-remove", wire.StatusAccessDenied, wire.StatusInvalidHandle, wire.StatusSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send := func(request []byte, status uint32) []byte {
				t.Helper()
				binary.LittleEndian.PutUint64(request[24:], messageID)
				mustWrite(t, fc, request)
				hdr, reply := readReply(t, fc)
				if hdr.Status != status || hdr.MessageId != messageID || hdr.Command != binary.LittleEndian.Uint16(request[12:]) {
					t.Fatalf("command %d: status %#x message %d, want %#x message %d", hdr.Command, hdr.Status, hdr.MessageId, status, messageID)
				}
				messageID++
				body := reply[wire.HeaderSize:]
				if status != wire.StatusSuccess && !bytes.Equal(body, []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
					t.Fatalf("error body %x", body)
				}
				return body
			}
			readSeed := func(id [16]byte) {
				t.Helper()
				body := send(buildRead(session, tree, id, 0, 4), wire.StatusSuccess)
				if len(body) != 20 || binary.LittleEndian.Uint32(body[4:]) != 4 || string(body[16:]) != "seed" {
					t.Fatalf("READ body %x", body)
				}
			}
			req := buildCreate(session, tree, tc.name, wire.FileCreate)
			binary.LittleEndian.PutUint32(req[wire.HeaderSize+40:], wire.FileDeleteOnClose)
			id := [16]byte(send(req, wire.StatusSuccess)[64:80])
			send(buildWrite(session, tree, id, 0, []byte("seed")), wire.StatusSuccess)
			observer := [16]byte(send(buildCreate(session, tree, tc.name, wire.FileOpen), wire.StatusSuccess)[64:80])
			checkCloseCount := func(count byte) {
				t.Helper()
				body := send(buildRead(session, tree, observer, 4, 1), wire.StatusSuccess)
				if len(body) != 17 || body[16] != count {
					t.Fatalf("expected %d Close callbacks, observer READ returned %x", count, body)
				}
			}
			req = buildClose(session, tree, id)
			binary.LittleEndian.PutUint16(req[wire.HeaderSize+2:], wire.CloseFlagPostQueryAttrib)
			body := send(req, tc.firstStatus)
			if tc.firstStatus == wire.StatusSuccess {
				emptyMetadata := make([]byte, 60)
				emptyMetadata[0], emptyMetadata[2] = 60, 1
				if !bytes.Equal(body, emptyMetadata) {
					t.Fatalf("CLOSE after failed Stat: %x", body)
				}
			}
			checkCloseCount(1)
			if tc.firstStatus == wire.StatusObjectNameCollision {
				readSeed(id)
				// The failed Close must also leave the name available until retry.
				other := [16]byte(send(buildCreate(session, tree, tc.name, wire.FileOpen), wire.StatusSuccess)[64:80])
				readSeed(other)
				send(buildClose(session, tree, other), wire.StatusSuccess)
			} else {
				send(buildRead(session, tree, id, 0, 4), wire.StatusInvalidHandle)
			}
			send(req, tc.retryStatus)
			send(buildRead(session, tree, id, 0, 4), wire.StatusInvalidHandle)
			send(req, wire.StatusInvalidHandle)
			if tc.firstStatus == wire.StatusObjectNameCollision {
				checkCloseCount(2)
			} else {
				checkCloseCount(1)
			}
			send(buildClose(session, tree, observer), wire.StatusSuccess)
			reopened := send(buildCreate(session, tree, tc.name, wire.FileOpen), tc.reopenStatus)
			if tc.reopenStatus == wire.StatusSuccess {
				other := [16]byte(reopened[64:80])
				readSeed(other)
				send(buildClose(session, tree, other), wire.StatusSuccess)
			}
		})
	}
}

type portNonrecursiveRemoveBackend struct {
	*vfs.LocalBackend
}

func (b portNonrecursiveRemoveBackend) Remove(ctx context.Context, path string) error {
	if path == "populated" {
		return os.Remove(filepath.Join(b.Root, "populated"))
	}
	return b.LocalBackend.Remove(ctx, path)
}

func TestPortNonrecursiveDirectoryRemove(t *testing.T) {
	local, err := vfs.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session, tree, send := openBackendFixture(t, portNonrecursiveRemoveBackend{local})
	open := func(name string, disposition, options uint32, messageID uint64) [16]byte {
		t.Helper()
		req := buildCreate(session, tree, name, disposition)
		binary.LittleEndian.PutUint32(req[wire.HeaderSize+40:], options)
		return [16]byte(send(req, messageID, wire.StatusSuccess)[64:80])
	}

	dir := open("populated", wire.FileOpenIf, wire.FileDirectoryFile|wire.FileDeleteOnClose, 3)
	marker := open("populated/marker", wire.FileOverwriteIf, 0, 4)
	send(buildWrite(session, tree, marker, 0, []byte("seed")), 5, wire.StatusSuccess)
	send(buildClose(session, tree, marker), 6, wire.StatusSuccess)

	for _, tc := range []struct {
		id     uint64
		status uint32
	}{{7, wire.StatusObjectNameCollision}, {8, wire.StatusInvalidHandle}} {
		got := send(buildClose(session, tree, dir), tc.id, tc.status)
		if !bytes.Equal(got, []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("CLOSE message %d: unexpected error body %x", tc.id, got)
		}
	}
	marker = open("populated/marker", wire.FileOpen, wire.FileDeleteOnClose, 9)
	got := send(buildRead(session, tree, marker, 0, 4), 10, wire.StatusSuccess)
	if len(got) != 20 || binary.LittleEndian.Uint32(got[4:]) != 4 || string(got[16:]) != "seed" {
		t.Fatalf("marker data after failed directory removal: %x", got)
	}
	send(buildClose(session, tree, marker), 11, wire.StatusSuccess)
	dir = open("populated", wire.FileOpen, wire.FileDirectoryFile|wire.FileDeleteOnClose, 12)
	send(buildClose(session, tree, dir), 13, wire.StatusSuccess)
	send(buildCreate(session, tree, "populated", wire.FileOpen), 14, wire.StatusObjectNameNotFound)
}
