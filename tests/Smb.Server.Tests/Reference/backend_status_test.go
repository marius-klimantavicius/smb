// Replay CREATE errors from a custom VFS through a mounted share on both servers.
package server

import (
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
}
