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
)

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	dir := flag.String("dir", "", "directory to export")
	dialect := flag.Uint("dialect", 0x0311, "maximum SMB dialect")
	encryption := flag.Bool("require-encryption", false, "require session encryption")
	flag.Parse()

	backend, err := vfs.NewLocalBackend(*dir)
	if err != nil {
		log.Fatal(err)
	}
	creds := ntlmssp.NewMemoryCredentials()
	creds.Add("WORKGROUP", "alice", "secret")
	options := []server.Option{
		server.WithAddr(*addr),
		server.WithShares(vfs.NewDiskShare("share", backend)),
		server.WithAuth(ntlmssp.NewServer(creds, "FILESRV")),
		server.WithDialect(uint16(*dialect)),
		server.WithLogger(slog.Default()),
	}
	if *encryption {
		options = append(options, server.WithEncryptionRequired())
	}
	srv, err := server.New(options...)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := srv.ListenAndServe(ctx); err != nil {
		log.Fatal(err)
	}
}
