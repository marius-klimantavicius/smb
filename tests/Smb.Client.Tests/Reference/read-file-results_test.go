// Run alongside generate-read-file.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"bytes"
	"errors"
	"io/fs"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestReadFileResults(t *testing.T) {
	const size = 2*64*1024 + 4
	for _, entry := range []struct {
		name, root, path string
	}{
		{"share", "", file},
		{"dirfs", "./parent/nested", `parent\nested\remote.bin`},
	} {
		for _, test := range []struct {
			fixture    scenario
			openStatus erref.NtStatus
			data       []byte
			operation  string
			cause      error
		}{
			{scenario{name: "open-failure", credits: 1}, erref.STATUS_OBJECT_NAME_NOT_FOUND, nil, "open", os.ErrNotExist},
			{scenario{name: "empty", credits: 1, replies: []int{eof}}, 0, []byte{}, "", nil},
			{scenario{name: "first-read-error", credits: 1, replies: []int{denied}}, 0, []byte{}, "read", os.ErrPermission},
			{scenario{"error-in-first-window", 1, size, []int{full, denied}, 0}, 0, []byte{}, "read", os.ErrPermission},
			{scenario{"error-after-completed-window", 1, size, []int{3, full, denied}, erref.STATUS_INVALID_HANDLE},
				0, []byte{0, 1, 2}, "read", os.ErrPermission},
		} {
			t.Run(entry.name+"/"+test.fixture.name, func(t *testing.T) {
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
					serveReadFileAt(server, test.fixture, entry.path, test.openStatus)
				}()

				dialer := smb.Dialer{
					MaxCreditBalance: test.fixture.credits,
					Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210},
					Initiator:        &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
				}
				session, err := dialer.Dial(client)
				check(err)
				share, err := session.Mount("fixture")
				check(err)
				read := share.ReadFile
				if entry.root != "" {
					read = share.DirFS(entry.root).(fs.ReadFileFS).ReadFile
				}
				data, err := read("./" + file)
				<-done
				if (data == nil) != (test.data == nil) || !bytes.Equal(data, test.data) {
					t.Fatalf("data = %#v, want %#v", data, test.data)
				}
				var path *os.PathError
				if test.cause == nil {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
				} else if !errors.As(err, &path) || path.Op != test.operation || path.Path != entry.path ||
					!errors.Is(err, test.cause) {
					t.Fatalf("error = %v, want %s %s: %v", err, test.operation, entry.path, test.cause)
				}
			})
		}
	}
}
