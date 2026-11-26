package server

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortLinuxDiskDirectoryNames(t *testing.T) {
	fc, root, session, tree := localDiskFixture(t)
	dir, err := os.MkdirTemp(root, "disk-directory-names-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})

	// Linux sorts by the original filename bytes. Three entries have the same SMB display name.
	entries := []struct {
		disk, display string
		size          int
	}{
		{"file-\x80", "file-�", 11},
		{"file-水", "file-水", 3},
		{"file-�", "file-�", 7},
		{"file-\xfe", "file-�", 5},
	}
	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		if err := os.WriteFile(filepath.Join(dir, entry.disk), bytes.Repeat([]byte{'x'}, entry.size), 0600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(t, fc, buildCreate(session, tree, filepath.Base(dir), wire.FileOpen))
	header, reply := readReply(t, fc)
	if header.Status != wire.StatusSuccess || len(reply) < 144 {
		t.Fatalf("CREATE: status %#x, reply length %d", header.Status, len(reply))
	}
	id := [16]byte(reply[128:144])
	mustWrite(t, fc, buildQueryDirectory(session, tree, id, "*"))
	header, reply = readReply(t, fc)
	endian := binary.LittleEndian
	if header.Status != wire.StatusSuccess || len(reply) < 72 ||
		endian.Uint16(reply[66:]) != 72 || int(endian.Uint32(reply[68:])) != len(reply)-72 {
		t.Fatalf("QUERY_DIRECTORY: status %#x, reply length %d", header.Status, len(reply))
	}

	data := reply[72:]
	for i, entry := range entries {
		expectedName := wire.UTF16ToBytes(entry.display)
		size := (wire.FileDirInfoMinSize + len(expectedName) + 7) &^ 7
		if len(data) < size {
			t.Fatalf("entry %d: only %d bytes remain, want %d", i, len(data), size)
		}
		nameLength := int(endian.Uint32(data[60:]))
		if nameLength > len(data)-wire.FileDirInfoMinSize || nameLength%2 != 0 {
			t.Fatalf("entry %d: invalid UTF-16 filename length %d", i, nameLength)
		}
		name := data[wire.FileDirInfoMinSize : wire.FileDirInfoMinSize+nameLength]
		fileSize := endian.Uint64(data[40:])
		if !bytes.Equal(name, expectedName) || fileSize != uint64(entry.size) {
			t.Fatalf("entry %d: got %q (%d bytes), want %q (%d bytes)",
				i, wire.UTF16FromBytes(name), fileSize, entry.display, entry.size)
		}
		next := size
		if i == len(entries)-1 {
			next = 0
		}
		if int(endian.Uint32(data)) != next {
			t.Fatalf("entry %d: next offset %d, want %d", i, endian.Uint32(data), next)
		}
		t.Logf("entry %d: %q, %d bytes", i, entry.display, entry.size)
		data = data[size:]
	}
	if len(data) != 0 {
		t.Fatalf("%d extra listing bytes", len(data))
	}
	mustWrite(t, fc, buildClose(session, tree, id))
	header, _ = readReply(t, fc)
	if header.Status != wire.StatusSuccess {
		t.Fatalf("CLOSE: status %#x", header.Status)
	}
}
