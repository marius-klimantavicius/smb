// Run alongside generate-read-file.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestDialTransportOwnership(t *testing.T) {
	for _, name := range []string{"reject-negotiate", "reject-setup", "cancel-before-dial", "cancel-negotiate", "cancel-setup", "missing-initiator", "unsupported-dialect"} {
		t.Run(name, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			limit := time.Now().Add(3 * time.Second)
			check(client.SetDeadline(limit))
			check(peer.SetDeadline(limit))
			ctx, cancel := context.WithDeadline(context.Background(), limit)
			defer cancel()
			dialer := smb.Dialer{
				Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
				Initiator:  &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
			}
			switch name {
			case "missing-initiator":
				dialer.Initiator = nil
			case "unsupported-dialect":
				dialer.Negotiator.SpecifiedDialect = 1
			case "cancel-before-dial":
				cancel()
			}

			result := make(chan error, 1)
			go func() {
				_, err := dialer.DialContext(ctx, client)
				result <- err
			}()
			switch name {
			case "cancel-negotiate":
				receive(peer, w.SMB2_NEGOTIATE)
				cancel()
			case "reject-negotiate":
				reply(peer, receive(peer, w.SMB2_NEGOTIATE), 1, erref.STATUS_NOT_SUPPORTED, &w.ErrorResponse{})
			case "cancel-setup", "reject-setup":
				reply(peer, receive(peer, w.SMB2_NEGOTIATE), 1, 0, &w.NegotiateResponse{
					SecurityMode: w.SMB2_NEGOTIATE_SIGNING_ENABLED, DialectRevision: w.SMB210,
					MaxTransactSize: 65536, MaxReadSize: 65536, MaxWriteSize: 65536,
					SystemTime: &w.Filetime{}, ServerStartTime: &w.Filetime{},
				})
				setup := receive(peer, w.SMB2_SESSION_SETUP)
				if name == "cancel-setup" {
					cancel()
				} else {
					reply(peer, setup, 1, erref.STATUS_LOGON_FAILURE, &w.ErrorResponse{})
				}
			}

			var err error
			select {
			case err = <-result:
			case <-time.After(time.Until(limit)):
				t.Fatal("dial did not return")
			}
			var internal *smb.InternalError
			var contextErr *smb.ContextError
			var response *smb.ResponseError
			var invalid *smb.InvalidResponseError
			switch name {
			case "missing-initiator", "unsupported-dialect":
				want := "Initiator is empty"
				if name == "unsupported-dialect" {
					want = "unsupported dialect specified"
				}
				if !errors.As(err, &internal) || internal.Message != want {
					t.Fatalf("dial error = %T %v", err, err)
				}
			case "cancel-before-dial", "cancel-negotiate", "cancel-setup":
				if !errors.As(err, &contextErr) || contextErr.Err != context.Canceled || contextErr.Timeout() {
					t.Fatalf("dial error = %T %v", err, err)
				}
			case "reject-negotiate":
				if !errors.As(err, &response) || response.Code != uint32(erref.STATUS_NOT_SUPPORTED) {
					t.Fatalf("dial error = %T %v", err, err)
				}
			case "reject-setup":
				want := fmt.Sprintf("expected status: %v, got %v", erref.STATUS_MORE_PROCESSING_REQUIRED, erref.STATUS_LOGON_FAILURE)
				if !errors.As(err, &invalid) || invalid.Message != want {
					t.Fatalf("dial error = %T %v", err, err)
				}
			}

			sentinel := []byte("end") // Three bytes leave the frame reader waiting for the rest of the header.
			if name == "missing-initiator" {
				read := make(chan []byte, 1)
				go func() {
					data := make([]byte, len(sentinel))
					if _, err := io.ReadFull(client, data); err != nil {
						data = nil
					}
					read <- data
				}()
				if n, err := peer.Write(sentinel); n != len(sentinel) || err != nil || !bytes.Equal(<-read, sentinel) {
					t.Fatalf("caller handoff write = %d, %v", n, err)
				}
				t.Logf("%T %v; caller read all three post-return bytes", err, err)
				return
			}
			// net.Pipe writes finish only after a reader consumes the data. There is no caller read here.
			if n, err := peer.Write(sentinel); n != len(sentinel) || err != nil {
				t.Fatalf("background reader handoff write = %d, %v", n, err)
			}
			t.Logf("%T %v; SMB reader consumed all three post-return bytes", err, err)
		})
	}
}
