// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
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
	readStarted := make(chan struct{})
	inFlight := make(chan struct{})
	closed := make(chan error, 1)
	go func() {
		handshake(server)
		id := serveOpen(server)
		read := func(offset uint64) w.PacketCodec {
			packet := receive(server, w.SMB2_READ)
			req := w.ReadRequestDecoder(packet.Data())
			if req.Offset() != offset || req.Length() != 1 || *req.FileId().Decode() != *id {
				t.Error("READ changed offset, size or file ID across LOGOFF")
			}
			return packet
		}
		firstRead := read(0)
		close(readStarted)
		denied := receive(server, w.SMB2_LOGOFF)
		reply(server, denied, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		reply(server, firstRead, 1, 0, &w.ReadResponse{Data: []byte{41}})
		pending := receive(server, w.SMB2_LOGOFF)
		close(inFlight)
		secondRead := read(1)
		reply(server, pending, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		reply(server, secondRead, 1, 0, &w.ReadResponse{Data: []byte{42}})
		serveCloseHandle(server, id, 0)
		final := receive(server, w.SMB2_LOGOFF)
		if final.SessionId() != denied.SessionId() || pending.SessionId() != denied.SessionId() ||
			pending.MessageId() != denied.MessageId()+1 || secondRead.MessageId() != pending.MessageId()+1 ||
			final.MessageId() != secondRead.MessageId()+2 || firstRead.TreeId() != secondRead.TreeId() ||
			firstRead.SessionId() != denied.SessionId() || secondRead.SessionId() != denied.SessionId() {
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
	share, err := session.Mount("fixture")
	check(err)
	opened, err := share.Open(file)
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
	var data [1]byte
	readOne := func(want byte) error {
		n, err := opened.Read(data[:])
		if err == nil && (n != 1 || data[0] != want) {
			t.Errorf("read = %d, %v; want %d", n, data, want)
		}
		return err
	}
	done := make(chan error, 1)
	go func() { done <- readOne(41) }()
	<-readStarted
	if err := session.Logoff(); err != os.ErrPermission {
		t.Fatalf("logoff = %v, want permission denied", err)
	}
	check(<-done)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	go func() { done <- session.WithContext(ctx).Logoff() }()
	<-inFlight
	cancel()
	assertContext(<-done, context.Canceled)
	check(readOne(42))
	check(opened.Close())
	check(session.Logoff())
	if err := <-closed; err != io.EOF {
		t.Fatalf("peer after logoff = %v, want EOF", err)
	}
	assertContext(canceled.Logoff(), context.Canceled)
}
