package main

import (
	"context"
	"flag"
	"log"
	"log/slog"
	"os/signal"
	"syscall"

	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/server"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

// The encrypted upstream example defaults to SMB 3.0.2. Enable 3.1.1 for the dialect probe.
func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	dir := flag.String("dir", "", "directory to export")
	flag.Parse()
	backend, err := vfs.NewLocalBackend(*dir)
	if err != nil {
		log.Fatal(err)
	}
	creds := ntlmssp.NewMemoryCredentials()
	creds.Add("WORKGROUP", "alice", "secret")
	srv, err := server.New(
		server.WithAddr(*addr),
		server.WithShares(vfs.NewDiskShare("share", backend)),
		server.WithAuth(ntlmssp.NewServer(creds, "FILESRV")),
		server.WithEncryptionRequired(),
		server.WithDialect(wire.DialectSMB311),
		server.WithLogger(slog.Default()),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := srv.ListenAndServe(ctx); err != nil {
		log.Fatal(err)
	}
}
