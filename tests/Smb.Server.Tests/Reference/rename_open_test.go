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
	rename := func(t *testing.T, id [16]byte, parent, target string, replace bool, status uint32) {
		t.Helper()
		relative, err := filepath.Rel(root, filepath.Join(parent, target))
		if err != nil {
			t.Fatal(err)
		}
		encoded := wire.UTF16ToBytes(filepath.ToSlash(relative))
		body := make([]byte, 20, 20+len(encoded))
		if replace {
			body[0] = 1
		}
		binary.LittleEndian.PutUint32(body[16:], uint32(len(encoded)))
		exchange(t, buildSetInfo(session, tree, id, wire.FileRenameInformation, append(body, encoded...)), status)
	}

	for _, tc := range []struct {
		name          string
		replaceParent bool
		closeStatus   uint32
	}{
		{"missing-parent-on-close", false, wire.StatusSuccess},
		{"regular-file-parent-on-close", true, wire.StatusAccessDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := filepath.Join(dir, tc.name)
			moved := parent + ".moved"
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(parent, "entry"), []byte("open data"), 0600); err != nil {
				t.Fatal(err)
			}
			req := buildCreate(session, tree, filepath.Base(dir)+"/"+tc.name+"/entry", wire.FileOpen)
			binary.LittleEndian.PutUint32(req[wire.HeaderSize+40:], wire.FileDeleteOnClose)
			created := exchange(t, req, wire.StatusSuccess)
			if len(created) < 144 {
				t.Fatalf("short CREATE: %d bytes", len(created))
			}
			id := [16]byte(created[128:144])
			if err := os.Rename(parent, moved); err != nil {
				t.Fatal(err)
			}
			if tc.replaceParent {
				if err := os.WriteFile(parent, []byte("replacement"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			read := exchange(t, buildRead(session, tree, id, 0, 9), wire.StatusSuccess)
			if len(read) != 89 || string(read[80:]) != "open data" {
				t.Fatalf("open data mismatch: %x", read)
			}
			exchange(t, buildClose(session, tree, id), tc.closeStatus)
			exchange(t, buildRead(session, tree, id, 0, 9), wire.StatusInvalidHandle)
			if got, err := os.ReadFile(filepath.Join(moved, "entry")); err != nil || string(got) != "open data" {
				t.Fatalf("moved entry: %q, %v", got, err)
			}
			if tc.replaceParent {
				if got, err := os.ReadFile(parent); err != nil || string(got) != "replacement" {
					t.Fatalf("replacement: %q, %v", got, err)
				}
			}
		})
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
				rename(t, id, dir, name, false, wire.StatusObjectNameCollision)
				rename(t, id, dir, name, true, wire.StatusSuccess)
				rename(t, id, dir, name+".moved", false, wire.StatusSuccess)
				rename(t, id, dir, name, false, wire.StatusObjectNameNotFound)
				rename(t, id, dir, name, true, wire.StatusObjectNameNotFound)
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

	for _, tc := range []struct {
		name      string
		directory bool
	}{
		{"file-onto-directory", false},
		{"directory-onto-directory", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(dir, tc.name)
			source := filepath.Join(root, "source")
			moved := filepath.Join(root, "moved")
			empty := filepath.Join(root, "empty")
			occupied := filepath.Join(root, "occupied")
			for _, path := range []string{empty, occupied} {
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			sourceData := []byte("original bytes")
			destinationData := []byte("destination bytes")
			sourceContents, movedContents := source, moved
			if tc.directory {
				if err := os.Mkdir(source, 0700); err != nil {
					t.Fatal(err)
				}
				sourceContents = filepath.Join(source, "marker.txt")
				movedContents = filepath.Join(moved, "marker.txt")
			}
			occupiedContents := filepath.Join(occupied, "keep.txt")
			if err := os.WriteFile(sourceContents, sourceData, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(occupiedContents, destinationData, 0600); err != nil {
				t.Fatal(err)
			}
			checkContents := func(path string, want []byte) {
				t.Helper()
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("%s contains %q, want %q: %v", path, got, want, err)
				}
			}
			checkDestinations := func() {
				t.Helper()
				if entries, err := os.ReadDir(empty); err != nil || len(entries) != 0 {
					t.Fatalf("empty destination changed: %v, %v", entries, err)
				}
				if entries, err := os.ReadDir(occupied); err != nil || len(entries) != 1 {
					t.Fatalf("occupied destination changed: %v, %v", entries, err)
				}
				checkContents(occupiedContents, destinationData)
			}

			req := buildCreate(session, tree, filepath.ToSlash(filepath.Join(filepath.Base(dir), tc.name, "source")), wire.FileOpen)
			if tc.directory {
				binary.LittleEndian.PutUint32(req[wire.HeaderSize+40:], wire.FileDirectoryFile)
			}
			reply := exchange(t, req, wire.StatusSuccess)
			if len(reply) < 144 {
				t.Fatalf("short CREATE: %d bytes", len(reply))
			}
			id := [16]byte(reply[128:144])

			if tc.directory {
				rename(t, id, root, "source", true, wire.StatusObjectNameCollision)
			}
			rename(t, id, root, "occupied", true, wire.StatusObjectNameCollision)
			rename(t, id, root, "empty", true, wire.StatusObjectNameCollision)
			checkContents(sourceContents, sourceData)
			checkDestinations()

			rename(t, id, root, "moved", true, wire.StatusSuccess)
			if _, err := os.Lstat(source); !os.IsNotExist(err) {
				t.Fatalf("expected original path to be absent after rename: %v", err)
			}
			rename(t, id, root, "empty", true, wire.StatusObjectNameNotFound)
			rename(t, id, root, "empty", false, wire.StatusObjectNameCollision)
			exchange(t, buildClose(session, tree, id), wire.StatusSuccess)
			checkContents(movedContents, sourceData)
			checkDestinations()
		})
	}
}
