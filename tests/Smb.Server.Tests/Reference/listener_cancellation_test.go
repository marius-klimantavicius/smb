package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"syscall"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortListenerAlreadyCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	newServer := func(t *testing.T, address string) (*Server, *bytes.Buffer) {
		t.Helper()
		output := new(bytes.Buffer)
		server, err := New(WithAddr(address), WithLogger(slog.New(slog.NewJSONHandler(output, nil))),
			WithShares(vfs.NewDiskShare("share", vfs.NewPipeBackend())))
		if err != nil {
			t.Fatal(err)
		}
		return server, output
	}

	checkClosedListener := func(t *testing.T, output *bytes.Buffer) {
		t.Helper()
		var record struct {
			Msg  string `json:"msg"`
			Addr string `json:"addr"`
		}
		if err := json.Unmarshal(output.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		endpoint, err := net.ResolveTCPAddr("tcp", record.Addr)
		if err != nil || record.Msg != "smb server listening" || endpoint.Port == 0 || !endpoint.IP.IsLoopback() {
			t.Fatalf("unexpected startup log: %s", output)
		}
		rebound, err := net.Listen("tcp", record.Addr)
		if err != nil {
			t.Fatalf("rebind %s: %v", record.Addr, err)
		}
		rebound.Close()
	}

	for _, address := range []string{"127.0.0.1:0", "localhost:0"} {
		t.Run(address, func(t *testing.T) {
			server, output := newServer(t, address)
			if err := server.ListenAndServe(ctx); err != nil {
				t.Fatal(err)
			}
			checkClosedListener(t, output)
		})
	}

	t.Run("occupied port", func(t *testing.T) {
		reserved, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer reserved.Close()
		server, output := newServer(t, reserved.Addr().String())
		if err := server.ListenAndServe(ctx); !errors.Is(err, syscall.EADDRINUSE) || output.Len() != 0 {
			t.Fatalf("expected address in use without a startup log, got %v and %q", err, output)
		}
		if err := reserved.Close(); err != nil {
			t.Fatal(err)
		}
		if err := server.ListenAndServe(ctx); err != nil {
			t.Fatal(err)
		}
		checkClosedListener(t, output)
	})

	t.Run("invalid address", func(t *testing.T) {
		server, output := newServer(t, "127.0.0.1")
		var addressError *net.AddrError
		if err := server.ListenAndServe(ctx); !errors.As(err, &addressError) || output.Len() != 0 {
			t.Fatalf("expected an address error without a startup log, got %v and %q", err, output)
		}
	})
}
