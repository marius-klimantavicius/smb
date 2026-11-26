package server

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortRenameOpenFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix open-file rename semantics")
	}
	fc, root, session, tree := localDiskFixture(t)
	dir, err := os.MkdirTemp(root, "rename-open-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	messageID := uint64(10)
	exchange := func(t *testing.T, req []byte, status uint32) []byte {
		t.Helper()
		binary.LittleEndian.PutUint64(req[24:], messageID)
		mustWrite(t, fc, req)
		h, reply := readReply(t, fc)
		if h.Command != binary.LittleEndian.Uint16(req[12:]) || h.MessageId != messageID || h.Status != status {
			t.Errorf("request %d command %#x: status %#x, want %#x", messageID, h.Command, h.Status, status)
		}
		messageID++
		return reply
	}

	for _, tc := range []struct {
		name                   string
		rename, pending, clear bool
	}{
		{"pending", false, true, false},
		{"cleared", false, true, true},
		{"renamed", true, false, false},
		{"renamed-pending", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := tc.name + ".txt"
			path := filepath.Join(dir, name)
			data := []byte(tc.name)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			req := buildCreate(session, tree, filepath.Base(dir)+"/"+name, wire.FileOpen)
			if tc.pending {
				binary.LittleEndian.PutUint32(req[104:], wire.FileDeleteOnClose)
			}
			reply := exchange(t, req, wire.StatusSuccess)
			if len(reply) < 144 {
				t.Fatalf("short CREATE: %d bytes", len(reply))
			}
			id := [16]byte(reply[128:144])

			checkStandard := func(wantPending byte) {
				t.Helper()
				info := exchange(t, buildQueryInfo(session, tree, id, wire.FileStandardInfoClass), wire.StatusSuccess)
				if len(info) != 96 || info[92] != wantPending ||
					binary.LittleEndian.Uint64(info[80:]) != uint64(len(data)) {
					t.Fatalf("unexpected FILE_STANDARD_INFORMATION for DeletePending=%d and size=%d: %x", wantPending, len(data), info)
				}
			}
			if tc.clear {
				checkStandard(1)
				exchange(t, buildSetInfo(session, tree, id, wire.FileDispositionInformation, []byte{0}), wire.StatusSuccess)
			}
			if tc.rename {
				rename := func(target string, replace bool, status uint32) {
					t.Helper()
					encoded := wire.UTF16ToBytes(target)
					body := make([]byte, 20, 20+len(encoded))
					if replace {
						body[0] = 1
					}
					binary.LittleEndian.PutUint32(body[16:], uint32(len(encoded)))
					exchange(t, buildSetInfo(session, tree, id, wire.FileRenameInformation, append(body, encoded...)), status)
				}
				rename(name, false, wire.StatusObjectNameCollision)
				rename(name, true, wire.StatusSuccess)
				rename(name+".moved", false, wire.StatusSuccess)
				rename(name, false, wire.StatusObjectNameNotFound)
				rename(name, true, wire.StatusObjectNameNotFound)
			}
			if tc.pending && !tc.clear {
				checkStandard(1)
			} else {
				checkStandard(0)
			}
			reply = exchange(t, buildRead(session, tree, id, 0, uint32(len(data))), wire.StatusSuccess)
			if len(reply) < 80 || !bytes.Equal(data, reply[80:]) {
				t.Fatal("file ID no longer reads the original bytes")
			}
			reply = exchange(t, buildClose(session, tree, id), wire.StatusSuccess)
			if len(reply) != 124 || binary.LittleEndian.Uint16(reply[64:]) != 60 ||
				binary.LittleEndian.Uint16(reply[66:]) != 0 ||
				binary.LittleEndian.Uint64(reply[104:]) != uint64(len(data)) ||
				binary.LittleEndian.Uint64(reply[112:]) != uint64(len(data)) {
				t.Fatalf("unexpected CLOSE response for size %d: %x", len(data), reply)
			}
			exchange(t, buildRead(session, tree, id, 0, uint32(len(data))), wire.StatusInvalidHandle)

			got, err := os.ReadFile(path)
			if tc.rename || tc.pending && !tc.clear {
				if !os.IsNotExist(err) {
					t.Fatalf("expected original path to be absent, got %v", err)
				}
			} else if err != nil || !bytes.Equal(data, got) {
				t.Fatalf("original file %q, %v", got, err)
			}
			if tc.rename {
				got, err = os.ReadFile(path + ".moved")
				if err != nil || !bytes.Equal(data, got) {
					t.Fatalf("renamed file %q, %v", got, err)
				}
			}
		})
	}
}
