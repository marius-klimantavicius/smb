// Run inside smb/server in the pinned Go source tree. Set the two SMB_FIXTURE
// variables to run the same requests against the managed loopback test host.
package server

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortNotifyDirectoryChanges(t *testing.T) {
	const (
		added    = "000000000100000004000000610032f3" // a🌲
		removed  = "000000000200000004000000610032f3"
		addedZ   = "0000000001000000020000007a00"
		removedZ = "0000000002000000020000007a00"
	)
	cases := []struct {
		name, change     string
		filter, capacity uint32
		body             string
	}{
		{"addition-with-zero-filter", "add", 0, 128, added},
		{"removal-with-directory-filter", "remove", FileNotifyChangeDirName, 128, removed},
		{"size-change", "grow", FileNotifyChangeSize, 128, "000000000300000004000000610032f3"},
		{"size-ignored-before-addition", "grow-then-add", FileNotifyChangeFileName, 128, addedZ},
		{"exact-capacity", "add", FileNotifyChangeAttributes, 16, added},
		{"short-by-one", "add", FileNotifyChangeAttributes, 15, ""},
		{"zero-capacity", "add", FileNotifyChangeAttributes, 0, ""},
		{"rename-and-rearm", "rename", FileNotifyChangeFileName, 30, addedZ + removed},
		{"rename-cutoff-and-rearm", "rename", FileNotifyChangeFileName, 29, addedZ},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var client net.Conn
			root := t.TempDir()
			if endpoint := os.Getenv("SMB_FIXTURE_ENDPOINT"); endpoint != "" {
				root = os.Getenv("SMB_FIXTURE_ROOT")
				if root == "" {
					t.Fatal("SMB_FIXTURE_ROOT must be the disposable share directory")
				}
				var err error
				client, err = net.DialTimeout("tcp", endpoint, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				backend, err := vfs.NewLocalBackend(root)
				if err != nil {
					t.Fatal(err)
				}
				var server net.Conn
				client, server = newPipeConns()
				defer serveOn(newTestServer(backend), server)()
			}
			defer client.Close()
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			directory, err := os.MkdirTemp(root, "notify-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(directory) })
			path := filepath.Join(directory, "a🌲")
			create := func(name, contents string) {
				f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if _, err := f.WriteString(contents); err != nil {
					t.Fatal(err)
				}
			}
			if tc.change != "add" {
				create(path, "1")
			}
			fc := transport.NewFramedConn(client)
			negotiate(t, fc)
			session := sessionSetup(t, fc)
			tree := treeConnect(t, fc, session)
			mustWrite(t, fc, buildCreate(session, tree, filepath.Base(directory), wire.FileOpen))
			header, response := readReply(t, fc)
			if header.Status != wire.StatusSuccess || len(response) < 144 {
				t.Fatal("failed to open watched directory")
			}
			var id [16]byte
			copy(id[:], response[128:144])
			arm := func(messageID uint64, capacity uint32) wire.Header {
				t.Helper()
				request := buildChangeNotify(session, tree, id, tc.filter)
				binary.LittleEndian.PutUint64(request[24:], messageID)
				binary.LittleEndian.PutUint32(request[68:], capacity)
				mustWrite(t, fc, request)
				pending, _ := readReply(t, fc)
				if pending.Command != wire.CmdChangeNotify || pending.MessageId != messageID ||
					pending.SessionId != session || pending.Status != wire.StatusPending || pending.Credit != 0 || pending.AsyncId == 0 {
					t.Fatalf("invalid interim reply %+v", pending)
				}
				return pending
			}
			checkFinal := func(pending wire.Header, body string) {
				t.Helper()
				final, message := readReply(t, fc)
				want, err := hex.DecodeString(body)
				if err != nil {
					t.Fatal(err)
				}
				if final.Command != pending.Command || final.MessageId != pending.MessageId || final.SessionId != session ||
					final.Status != wire.StatusSuccess || final.AsyncId != pending.AsyncId || final.Credit != 1 ||
					!bytes.Equal(message[64:], want) {
					t.Fatalf("unexpected final reply: %+v body=%x, want body=%x", final, message[64:], want)
				}
			}
			start := time.Now()
			pending := arm(40, tc.capacity)
			renamed := filepath.Join(directory, "z")
			switch tc.change {
			case "remove":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "rename":
				if err := os.Rename(path, renamed); err != nil {
					t.Fatal(err)
				}
			case "add":
				create(path, "12")
			case "grow", "grow-then-add":
				if err := os.WriteFile(path, []byte("12"), 0600); err != nil {
					t.Fatal(err)
				}
				if tc.change == "grow-then-add" {
					time.Sleep(750 * time.Millisecond)
					create(renamed, "")
				}
			}
			checkFinal(pending, tc.body)
			t.Logf("body=%s elapsed=%v", tc.body, time.Since(start))
			if tc.change == "rename" {
				// A new watch on the same handle snapshots the renamed entry even if
				// the first reply had insufficient space for the original name.
				rearmed := arm(41, 128)
				if err := os.Remove(renamed); err != nil {
					t.Fatal(err)
				}
				checkFinal(rearmed, removedZ)
			}
		})
	}
}
