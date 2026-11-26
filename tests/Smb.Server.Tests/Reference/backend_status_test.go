// Replay CREATE errors from a custom VFS through a mounted share on both servers.
package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type contextualErrorBackend struct{}

func (contextualErrorBackend) Open(_ context.Context, opts vfs.OpenOptions) (vfs.Handle, error) {
	var cause error
	switch opts.Path {
	case "read-status":
		return portReadStatusHandle{}, nil
	case "missing", "missing-directory":
		cause = fs.ErrNotExist
	case "exists":
		cause = fs.ErrExist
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

func TestPortWrappedBackendStatus(t *testing.T) {
	client, peer := newPipeConns()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	defer serveOn(newTestServer(contextualErrorBackend{}), peer)()
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	tree := treeConnect(t, fc, session)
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
		req := buildCreate(session, tree, tc.path, wire.FileOpen)
		id := uint64(i + 3)
		binary.LittleEndian.PutUint64(req[24:], id)
		mustWrite(t, fc, req)
		h, _ := readReply(t, fc)
		if h.Command != wire.CmdCreate || h.MessageId != id || h.Status != tc.status {
			t.Errorf("CREATE %q: command %d message %d status %#x, want message %d status %#x", tc.path, h.Command, h.MessageId, h.Status, id, tc.status)
		}
	}

	send := func(req []byte, id uint64, status uint32) []byte {
		t.Helper()
		binary.LittleEndian.PutUint64(req[24:], id)
		mustWrite(t, fc, req)
		h, reply := readReply(t, fc)
		if h.Status != status || h.MessageId != id {
			t.Fatalf("command %d: status %#x message %d, want %#x message %d", h.Command, h.Status, h.MessageId, status, id)
		}
		return reply[wire.HeaderSize:]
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
