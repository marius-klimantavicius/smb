// Run with the context-deadline oracle in a disposable go-smb2 v1.1.0 checkout.
package main

import (
	"context"
	"errors"
	"os"
	"testing"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestMkdirCloseCancellation(t *testing.T) {
	for _, test := range []struct {
		name, input, errorPath string
		recursive              bool
		statuses               []erref.NtStatus
	}{
		{"mkdir", "././top/leaf", `top\leaf`, false, nil},
		{"existing-directory", "././top/leaf", "top", true, nil},
		{"new-directory", "././leaf", "leaf", true, []erref.NtStatus{erref.STATUS_OBJECT_NAME_NOT_FOUND}},
		{"collision-recheck", "././leaf", "leaf", true, []erref.NtStatus{erref.STATUS_OBJECT_NAME_NOT_FOUND, erref.STATUS_OBJECT_NAME_COLLISION}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := deadlinePair(t)
			go handshake(server)
			dialer := deadlineDialer()
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			view := share.WithContext(ctx)
			result := make(chan error, 1)
			go func() {
				if test.recursive {
					result <- view.MkdirAll(test.input, 0755)
				} else {
					result <- view.Mkdir(test.input, 0755)
				}
			}()
			for _, status := range test.statuses {
				reply(server, receive(server, w.SMB2_CREATE), 1, status, &w.ErrorResponse{})
			}
			now := &w.Filetime{}
			reply(server, receive(server, w.SMB2_CREATE), 1, 0, &w.CreateResponse{
				FileId: &w.FileId{Persistent: [8]byte{1}}, FileAttributes: w.FILE_ATTRIBUTE_DIRECTORY,
				CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
			receive(server, w.SMB2_CLOSE)
			cancel()
			err = <-result
			var pathError *os.PathError
			if !errors.As(err, &pathError) || pathError.Op != "mkdir" || pathError.Path != test.errorPath {
				t.Fatalf("unexpected path error: %v", err)
			}
			if test.name == "collision-recheck" {
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("expected the original name collision, got %v", err)
				}
			} else {
				var canceled *smb.ContextError
				if !errors.As(err, &canceled) || canceled.Err != context.Canceled {
					t.Fatalf("expected share cancellation, got %v", err)
				}
			}
			t.Log(err)
		})
	}
}
