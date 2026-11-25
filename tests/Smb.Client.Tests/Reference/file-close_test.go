// Run alongside generate-read-file.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestFileClose(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	done := make(chan struct{})
	go func() {
		defer close(done)
		handshake(server)
		serveClose(server, 0)
		serveClose(server, erref.STATUS_ACCESS_DENIED, 0)
		serveReadFile(server, scenario{credits: 1, replies: []int{eof}})
		serveClose(server)
		reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	}()

	dialer := smb.Dialer{
		MaxCreditBalance: 1,
		Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator:        &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
	}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opened, err := share.WithContext(ctx).Open(file)
	check(err)
	check(opened.Close())
	if cause := closeCause(t, opened.Close()); cause != os.ErrInvalid {
		t.Fatalf("expected invalid argument on repeated close, got %v", cause)
	}
	cancel()
	if cause := closeCause(t, opened.Close()); cause != os.ErrInvalid {
		t.Fatalf("expected invalid argument on repeated close after cancellation, got %v", cause)
	}
	t.Log("First close succeeds and sends one CLOSE. Repeated closes report invalid argument even after context cancellation.")

	opened, err = share.Open(file)
	check(err)
	if cause := closeCause(t, opened.Close()); cause != os.ErrPermission {
		t.Fatalf("expected permission denied, got %v", cause)
	}
	check(opened.Close())
	if cause := closeCause(t, opened.Close()); cause != os.ErrInvalid {
		t.Fatalf("expected invalid argument after close retry, got %v", cause)
	}
	t.Log("Failed close reports permission denied. A retry succeeds using the same handle.")

	data, err := share.ReadFile(file)
	check(err)
	if len(data) != 0 {
		t.Fatalf("read an empty file: got %d bytes", len(data))
	}
	t.Log("Normal ReadFile cleanup sends one CLOSE.")

	ctx, cancelOpen := context.WithCancel(context.Background())
	defer cancelOpen()
	opened, err = share.WithContext(ctx).Open(file)
	check(err)
	cancelOpen()
	for i := 0; i < 2; i++ {
		cause := closeCause(t, opened.Close())
		if canceled, ok := cause.(*smb.ContextError); !ok || canceled.Err != context.Canceled {
			t.Fatalf("expected a canceled context error, got %v", cause)
		}
	}
	check(share.Umount())
	<-done
	t.Log("Canceled close leaves the handle open and sends no CLOSE. Cleanup disconnects the tree.")
}

func closeCause(t *testing.T, err error) error {
	t.Helper()
	path, ok := err.(*os.PathError)
	if !ok || path.Op != "close" || path.Path != file {
		t.Fatalf("expected a close path error for %s, got %v", file, err)
	}
	return path.Err
}

type treeDisconnectResponse struct{ w.TreeDisconnectResponse }

// The pinned encoder's Size omits the SMB header.
func (*treeDisconnectResponse) Size() int { return 64 + 4 }

func serveClose(conn net.Conn, statuses ...erref.NtStatus) {
	now := &w.Filetime{}
	fileID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	reply(conn, receive(conn, w.SMB2_CREATE), 1, 0, &w.CreateResponse{
		FileId: fileID, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
	})
	for _, status := range statuses {
		packet := receive(conn, w.SMB2_CLOSE)
		request := w.CloseRequestDecoder(packet.Data())
		if request.IsInvalid() || *request.FileId().Decode() != *fileID {
			panic("invalid CLOSE request")
		}
		if status == 0 {
			reply(conn, packet, 1, 0, &w.CloseResponse{
				CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
		} else {
			reply(conn, packet, 1, status, &w.ErrorResponse{})
		}
	}
}
