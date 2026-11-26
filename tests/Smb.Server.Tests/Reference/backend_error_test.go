package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type portErrorBackend struct{ vfs.Backend }

func (backend portErrorBackend) Open(ctx context.Context, options vfs.OpenOptions) (vfs.Handle, error) {
	if options.Path == "retryable" {
		return nil, errors.New("the backend cannot open this path right now")
	}
	return backend.Backend.Open(ctx, options)
}

func TestPortBackendErrorContinues(t *testing.T) {
	client, server := newPipeConns()
	defer client.Close()
	defer serveOn(newTestServer(portErrorBackend{newMemBackend()}), server)()
	peer := transport.NewFramedConn(client)
	negotiate(t, peer)
	session := sessionSetup(t, peer)
	tree := treeConnect(t, peer, session)
	mustWrite(t, peer, buildCreate(session, tree, "retryable", wire.FileOpenIf))
	if header, _ := readReply(t, peer); header.Status != wire.StatusAccessDenied {
		t.Fatalf("backend error status = %x, want access denied", header.Status)
	}
	mustWrite(t, peer, buildCreate(session, tree, "ordinary", wire.FileOpenIf))
	if header, _ := readReply(t, peer); header.Status != wire.StatusSuccess {
		t.Fatalf("subsequent create status = %x, want success", header.Status)
	}
}

type portStatFailureBackend struct {
	vfs.Backend
	closed chan [3]context.Context
}

func (backend portStatFailureBackend) Open(ctx context.Context, options vfs.OpenOptions) (vfs.Handle, error) {
	handle, err := backend.Backend.Open(ctx, options)
	if err != nil || options.Path != "ordinary" {
		return handle, err
	}
	return &portStatFailureHandle{Handle: handle, open: ctx, closed: backend.closed}, nil
}

type portStatFailureHandle struct {
	vfs.Handle
	open, stat context.Context
	closed     chan [3]context.Context
}

func (handle *portStatFailureHandle) Stat(ctx context.Context) (vfs.FileInfo, error) {
	handle.stat = ctx
	return vfs.FileInfo{}, os.ErrNotExist
}

func (handle *portStatFailureHandle) Close(ctx context.Context) error {
	_ = handle.Handle.Close(ctx)
	handle.closed <- [3]context.Context{handle.open, handle.stat, ctx}
	return os.ErrPermission
}

func TestPortBackendCreateStatFailure(t *testing.T) {
	backend := portStatFailureBackend{newMemBackend(), make(chan [3]context.Context, 1)}
	client, server := newPipeConns()
	defer client.Close()
	defer serveOn(newTestServer(backend), server)()
	peer := transport.NewFramedConn(client)
	negotiate(t, peer)
	session := sessionSetup(t, peer)
	tree := treeConnect(t, peer, session)
	mustWrite(t, peer, buildCreate(session, tree, "ordinary", wire.FileOpenIf))
	header, reply := readReply(t, peer)
	if header.Status != wire.StatusObjectNameNotFound || !bytes.Equal(reply[wire.HeaderSize:], []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("CREATE status=%#x body=%x", header.Status, reply[wire.HeaderSize:])
	}
	select {
	case calls := <-backend.closed:
		if calls[0].Done() == nil || calls[0].Err() != nil || calls[0] != calls[1] || calls[0] != calls[2] {
			t.Fatal("Open, Stat and cleanup Close must receive the same live connection context")
		}
	default:
		t.Fatal("CREATE returned before closing the handle")
	}
	mustWrite(t, peer, buildCreate(session, tree, "next", wire.FileOpenIf))
	if header, _ := readReply(t, peer); header.Status != wire.StatusSuccess {
		t.Fatalf("subsequent CREATE status=%#x", header.Status)
	}
}

type portMetadataBackend struct {
	vfs.Backend
	times [4]time.Time
}

func (backend portMetadataBackend) Open(ctx context.Context, options vfs.OpenOptions) (vfs.Handle, error) {
	handle, err := backend.Backend.Open(ctx, options)
	if err != nil {
		return nil, err
	}
	return portMetadataHandle{handle, backend.times}, nil
}

type portMetadataHandle struct {
	vfs.Handle
	times [4]time.Time
}

func (handle portMetadataHandle) Stat(ctx context.Context) (vfs.FileInfo, error) {
	info, err := handle.Handle.Stat(ctx)
	info.Attributes = 0x03 // Supply read-only and hidden independently of the handle type.
	if info.IsDir {
		info.Size = 0x100000002
	}
	info.CreationTime, info.LastAccess, info.LastWrite, info.ChangeTime =
		handle.times[0], handle.times[1], handle.times[2], handle.times[3]
	return info, err
}

func TestPortBackendMetadataAndRead(t *testing.T) {
	root := t.TempDir()
	const name = "ordinary.txt"
	if err := os.WriteFile(filepath.Join(root, name), []byte("abc"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "folder"), 0755); err != nil {
		t.Fatal(err)
	}
	local, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	modified := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	times := [4]time.Time{modified.AddDate(-1, 0, 0), modified.Add(time.Minute),
		modified.Add(2 * time.Minute), modified.Add(3 * time.Minute)}
	client, server := newPipeConns()
	defer client.Close()
	defer serveOn(newTestServer(portMetadataBackend{local, times}), server)()
	peer := transport.NewFramedConn(client)
	negotiate(t, peer)
	session := sessionSetup(t, peer)
	tree := treeConnect(t, peer, session)

	endian := binary.LittleEndian
	messageID := uint64(20)
	send := func(request []byte, status uint32) []byte {
		t.Helper()
		endian.PutUint64(request[24:], messageID)
		messageID++
		mustWrite(t, peer, request)
		hdr, reply := readReply(t, peer)
		if hdr.Status != status {
			t.Fatalf("command %d: status %x, want %x", hdr.Command, hdr.Status, status)
		}
		return reply[wire.HeaderSize:]
	}
	checkMetadata := func(body []byte) {
		t.Helper()
		for i, ts := range times {
			if got := endian.Uint64(body[8+i*8:]); got != wire.TimeToFiletime(ts) {
				t.Fatalf("timestamp %d: %#x, want %#x", i, got, wire.TimeToFiletime(ts))
			}
		}
	}
	created := send(buildCreate(session, tree, name, wire.FileOpen), wire.StatusSuccess)
	checkMetadata(created)
	var id [16]byte
	copy(id[:], created[64:80])
	data := send(buildRead(session, tree, id, 1, 8), wire.StatusSuccess)
	if endian.Uint16(data[2:]) != wire.HeaderSize+16 || endian.Uint32(data[4:]) != 2 || !bytes.Equal(data[16:], []byte("bc")) {
		t.Fatalf("short READ response: %x", data)
	}
	send(buildRead(session, tree, id, 3, 8), wire.StatusEndOfFile)
	send(buildRead(session, tree, id, 0, 0), wire.StatusEndOfFile)
	checkMetadata(send(buildQueryInfo(session, tree, id, wire.FileBasicInfoClass), wire.StatusSuccess))
	checkClose := func(id [16]byte, requestFlags, responseFlags uint16, size uint64, attributes uint32) {
		t.Helper()
		request := buildClose(session, tree, id)
		endian.PutUint16(request[wire.HeaderSize+2:], requestFlags)
		got := send(request, wire.StatusSuccess)
		want := make([]byte, 60)
		endian.PutUint16(want, 60)
		endian.PutUint16(want[2:], responseFlags)
		for i, timestamp := range times {
			endian.PutUint64(want[8+i*8:], wire.TimeToFiletime(timestamp))
		}
		endian.PutUint64(want[40:], size)
		endian.PutUint64(want[48:], size)
		endian.PutUint32(want[56:], attributes)
		if !bytes.Equal(got, want) {
			t.Fatalf("CLOSE flags=%#x: got %x, want %x", requestFlags, got, want)
		}
		t.Logf("CLOSE flags=%#04x body=%x", requestFlags, got)
	}
	checkClose(id, 0, 0, 3, 0x20)
	opened := send(buildCreate(session, tree, name, wire.FileOpen), wire.StatusSuccess)
	checkClose([16]byte(opened[64:80]), wire.CloseFlagPostQueryAttrib, 1, 3, 0x20)
	for _, flags := range []uint16{0x8000, 0x8001} {
		request := buildCreate(session, tree, "folder", wire.FileOpen)
		endian.PutUint32(request[wire.HeaderSize+40:], wire.FileDirectoryFile)
		opened := send(request, wire.StatusSuccess)
		checkClose([16]byte(opened[64:80]), flags, flags&1, 0x100000002, 0x10)
	}
}
