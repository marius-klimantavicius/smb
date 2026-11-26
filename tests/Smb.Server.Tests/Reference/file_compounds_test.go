package server

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortSuccessfulFileCompounds(t *testing.T) {
	runNTLMFileProbe(t, "--check-go-file-compounds")
}

func TestPortSignedFileSystemControls(t *testing.T) {
	runNTLMFileProbe(t, "--check-go-signed-fsctl")
}

func TestPortStandaloneInformation(t *testing.T) {
	runNTLMFileProbe(t, "--check-go-standalone-info")
}

func TestPortLocalChangeNotifications(t *testing.T) {
	runNTLMFileProbe(t, "--check-go-change-notify")
}

func TestPortDirectoryQueries(t *testing.T) {
	runNTLMFileProbe(t, "--check-go-directory-queries")
}

func runNTLMFileProbe(t *testing.T, probeArgument string) {
	t.Helper()
	host := os.Getenv("SMB_COMPOUND_TEST_HOST")
	if host == "" {
		t.Fatal("set SMB_COMPOUND_TEST_HOST to the absolute path of Smb.Server.Tests.dll")
	}
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	credentials := ntlmssp.NewMemoryCredentials()
	credentials.Add("TEST", "alice", "secret")
	shares := []vfs.Share{vfs.NewDiskShare("share", backend)}
	if probeArgument == "--check-go-signed-fsctl" {
		pipes := vfs.NewPipeBackend()
		pipes.Register("echo", func(input []byte) []byte { return input })
		shares = append(shares, vfs.NewDiskShare("pipes", pipes))
	}
	srv, err := New(WithShares(shares...),
		WithAuth(ntlmssp.NewServer(credentials, "SRV")), WithLogger(discardLogger()))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			srv.serveConn(ctx, connection)
		}
	}()

	probe := exec.CommandContext(ctx, "dotnet", host, probeArgument, listener.Addr().String(), root)
	output, err := probe.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", probeArgument, err, output)
	}
	t.Logf("\n%s", output)
}
