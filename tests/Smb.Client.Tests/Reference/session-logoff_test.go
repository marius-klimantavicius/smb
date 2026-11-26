// Run alongside generate-read-file.go in go-smb2 v1.1.0.
package main

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

// The transport closes normally but reports a cleanup error to the dialer.
type logoffConn struct{ net.Conn }

func (c logoffConn) Close() error {
	if err := c.Conn.Close(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func TestSessionLogoffRetry(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	check(client.SetDeadline(time.Now().Add(5 * time.Second)))
	check(server.SetDeadline(time.Now().Add(5 * time.Second)))
	inFlight := make(chan struct{})
	releaseReply := make(chan struct{})
	closed := make(chan error, 1)
	go func() {
		handshake(server)
		denied := receive(server, w.SMB2_LOGOFF)
		reply(server, denied, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		pending := receive(server, w.SMB2_LOGOFF)
		close(inFlight)
		<-releaseReply
		reply(server, pending, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		final := receive(server, w.SMB2_LOGOFF)
		if final.SessionId() != denied.SessionId() || pending.SessionId() != denied.SessionId() ||
			final.MessageId() != pending.MessageId()+1 || pending.MessageId() != denied.MessageId()+1 {
			t.Error("logoff retry changed session or skipped a message ID")
		}
		reply(server, final, 1, 0, &w.LogoffResponse{})
		var trailing [1]byte
		_, err := server.Read(trailing[:])
		closed <- err
	}()
	dialer := smb.Dialer{Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(logoffConn{client})
	check(err)
	_, err = session.Mount("fixture")
	check(err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled := session.WithContext(ctx)
	assertContext := func(err error, want error) {
		t.Helper()
		if cause, ok := err.(*smb.ContextError); !ok || cause.Err != want {
			t.Fatalf("logoff = %v, want context error %v", err, want)
		}
	}
	assertContext(canceled.Logoff(), context.Canceled)
	if err := session.Logoff(); err != os.ErrPermission {
		t.Fatalf("logoff = %v, want permission denied", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- session.WithContext(ctx).Logoff() }()
	<-inFlight
	cancel()
	assertContext(<-done, context.Canceled)
	close(releaseReply)
	check(session.Logoff())
	if err := <-closed; err != io.EOF {
		t.Fatalf("peer after logoff = %v, want EOF", err)
	}
	assertContext(canceled.Logoff(), context.Canceled)
}
