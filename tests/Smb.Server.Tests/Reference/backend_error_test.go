package server

import (
	"context"
	"errors"
	"testing"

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
