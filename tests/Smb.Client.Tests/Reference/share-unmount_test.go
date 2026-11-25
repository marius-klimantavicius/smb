// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"bytes"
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

func TestShareUnmount(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	pending := make(chan struct{})
	canceled := make(chan struct{})
	extra := make(chan error, 1)
	go func() {
		handshake(server)
		serveUnmount := func(status erref.NtStatus, response w.Packet) {
			reply(server, receiveUnmount(server), 1, status, response)
		}
		serveUnmount(erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		serveUnmount(0, &treeDisconnectResponse{})
		serveUnmount(0, &treeDisconnectResponse{})
		serveUnmount(erref.STATUS_NETWORK_NAME_DELETED, &w.ErrorResponse{})
		serveUnmount(0, &w.ErrorResponse{}) // Invalid TREE_DISCONNECT success body.

		request := receiveUnmount(server)
		close(pending)
		// The next request confirms that the previous send has completed.
		serveUnmount(0, &treeDisconnectResponse{})
		<-canceled
		reply(server, request, 1, 0, &treeDisconnectResponse{})
		serveUnmount(erref.STATUS_NETWORK_NAME_DELETED, &w.ErrorResponse{})

		var trailing [1]byte
		_, err := server.Read(trailing[:])
		extra <- err
	}()

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	view := share.WithContext(ctx)
	assertUnmountContext(t, view.Umount(), context.Canceled)

	if err := share.Umount(); err != os.ErrPermission {
		t.Fatalf("first unmount = %v, want permission denied", err)
	}
	check(share.Umount()) // Retry after refusal.
	check(share.Umount()) // The peer can accept another explicit unmount.
	assertDeletedTree := func(err error) {
		t.Helper()
		response, ok := err.(*smb.ResponseError)
		if !ok || response.Code != uint32(erref.STATUS_NETWORK_NAME_DELETED) {
			t.Fatalf("unmount = %v, want STATUS_NETWORK_NAME_DELETED", err)
		}
	}
	assertDeletedTree(share.Umount())
	assertUnmountContext(t, view.Umount(), context.Canceled)
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	assertUnmountContext(t, share.WithContext(expired).Umount(), context.DeadlineExceeded)

	live := view.WithContext(context.Background())
	err = live.Umount()
	if invalid, ok := err.(*smb.InvalidResponseError); !ok || invalid.Message != "broken tree disconnect response format" {
		t.Fatalf("unmount with malformed reply = %v", err)
	}
	inFlight, cancelFlight := context.WithCancel(context.Background())
	defer cancelFlight()
	result := make(chan error, 1)
	go func() { result <- share.WithContext(inFlight).Umount() }()
	<-pending
	check(live.Umount())
	cancelFlight()
	err = <-result
	close(canceled)
	assertUnmountContext(t, err, context.Canceled)
	assertDeletedTree(live.Umount())
	check(client.Close())
	if err := <-extra; err != io.EOF {
		t.Fatalf("unexpected bytes after the final unmount: %v", err)
	}
}

func receiveUnmount(conn net.Conn) w.PacketCodec {
	request := receive(conn, w.SMB2_TREE_DISCONNECT)
	if request.SessionId() != 13 || request.TreeId() != 17 || request.CreditCharge() != 1 ||
		!bytes.Equal(request.Data(), []byte{4, 0, 0, 0}) {
		panic("expected TREE_DISCONNECT for the mounted tree and session")
	}
	return request
}

func assertUnmountContext(t *testing.T, err, want error) {
	t.Helper()
	if cause, ok := err.(*smb.ContextError); !ok || cause.Err != want {
		t.Fatalf("unmount = %v, want context error %v", err, want)
	}
}
