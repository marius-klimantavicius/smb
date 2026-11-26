package server

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortCreateDispositions(t *testing.T) {
	fc, root, session, tree := localDiskFixture(t)
	const seed = "seed"
	messageID := uint64(3)
	exchange := func(t *testing.T, request []byte) (wire.Header, []byte) {
		t.Helper()
		binary.LittleEndian.PutUint64(request[24:], messageID)
		messageID++
		mustWrite(t, fc, request)
		return readReply(t, fc)
	}
	for _, tc := range []struct {
		name                                         string
		disposition, action, whenAbsent, whenPresent uint32
		truncates, writable                          bool
	}{
		{"supersede", wire.FileSupersede, wire.FileOverwritten, wire.StatusSuccess, wire.StatusSuccess, true, runtime.GOOS == "windows"},
		{"open", wire.FileOpen, wire.FileOpened, wire.StatusObjectNameNotFound, wire.StatusSuccess, false, true},
		{"create", wire.FileCreate, wire.FileCreated, wire.StatusSuccess, wire.StatusObjectNameCollision, false, runtime.GOOS == "windows"},
		{"open-if", wire.FileOpenIf, wire.FileOpened, wire.StatusObjectNameNotFound, wire.StatusSuccess, false, true},
		{"overwrite", wire.FileOverwrite, wire.FileOpened, wire.StatusSuccess, wire.StatusSuccess, true, true},
		{"overwrite-if", wire.FileOverwriteIf, wire.FileOverwritten, wire.StatusSuccess, wire.StatusSuccess, true, true},
	} {
		for _, exists := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/existing=%t", tc.name, exists), func(t *testing.T) {
				name := fmt.Sprintf("%s-%t.txt", tc.name, exists)
				path := filepath.Join(root, name)
				status := tc.whenAbsent
				var want []byte
				if exists {
					status = tc.whenPresent
					want = []byte(seed)
					if err := os.WriteFile(path, want, 0600); err != nil {
						t.Fatal(err)
					}
				}
				defer os.Remove(path)
				hdr, msg := exchange(t, buildCreate(session, tree, name, tc.disposition))
				if hdr.Status != status {
					t.Fatalf("CREATE status %x, want %x", hdr.Status, status)
				}
				if status == wire.StatusSuccess {
					if tc.truncates {
						want = nil
					}
					if len(msg) < 144 || binary.LittleEndian.Uint32(msg[68:]) != tc.action ||
						binary.LittleEndian.Uint64(msg[104:]) != uint64(len(want)) ||
						binary.LittleEndian.Uint64(msg[112:]) != uint64(len(want)) {
						t.Fatalf("CREATE action or file sizes differ, want action %d and size %d", tc.action, len(want))
					}
					var id [16]byte
					copy(id[:], msg[128:144])
					hdr, msg = exchange(t, buildWrite(session, tree, id, uint64(len(want)), []byte("!")))
					if tc.writable {
						if hdr.Status != wire.StatusSuccess || len(msg) < 72 || binary.LittleEndian.Uint32(msg[68:]) != 1 {
							t.Fatalf("WRITE status %x, expected one byte", hdr.Status)
						}
						want = append(want, '!')
					} else if hdr.Status != wire.StatusAccessDenied {
						t.Fatalf("WRITE status %x, want access denied", hdr.Status)
					}
					hdr, _ = exchange(t, buildClose(session, tree, id))
					if hdr.Status != wire.StatusSuccess {
						t.Fatalf("CLOSE status %x", hdr.Status)
					}
				}
				got, err := os.ReadFile(path)
				if !exists && status != wire.StatusSuccess {
					if !os.IsNotExist(err) {
						t.Fatalf("expected absent file, got %v", err)
					}
				} else if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("on disk %q, want %q (error %v)", got, want, err)
				}
			})
		}
	}
}
