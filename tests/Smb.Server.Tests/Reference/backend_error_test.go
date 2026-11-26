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
	checkMetadata(send(buildClose(session, tree, id), wire.StatusSuccess))
}
