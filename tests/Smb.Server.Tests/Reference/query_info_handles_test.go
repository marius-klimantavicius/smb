package server

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortQueryInfoOpenHandles(t *testing.T) {
	fc, root, session, tree := localDiskFixture(t)
	dir, err := os.MkdirTemp(root, "query-info-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "ordinary.txt")
	if err := os.WriteFile(file, []byte("ordinary file"), 0600); err != nil {
		t.Fatal(err)
	}
	messageID := uint64(3)
	exchange := func(request []byte) []byte {
		t.Helper()
		binary.LittleEndian.PutUint64(request[24:], messageID)
		mustWrite(t, fc, request)
		hdr, reply := readReply(t, fc)
		if hdr.Status != wire.StatusSuccess || hdr.Command != binary.LittleEndian.Uint16(request[12:]) || hdr.MessageId != messageID {
			t.Fatalf("request %d: command %d status %x reply ID %d", messageID, hdr.Command, hdr.Status, hdr.MessageId)
		}
		messageID++
		return reply[wire.HeaderSize:]
	}
	for _, path := range []string{dir, file} {
		stat, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatal(err)
		}
		open := buildCreate(session, tree, filepath.ToSlash(name), wire.FileOpen)
		binary.LittleEndian.PutUint32(open[88:], 0x10080) // DELETE and FILE_READ_ATTRIBUTES.
		binary.LittleEndian.PutUint32(open[96:], 7)       // Share read, write and delete.
		first := [16]byte(exchange(open)[64:80])
		second := [16]byte(exchange(open)[64:80])
		if stat.IsDir() {
			checkFileInformation(t, fc, session, tree, first, stat)
		} else {
			checkFilesystemInformation(t, fc, session, tree, first)
		}

		// The disposition belongs to the individual open, including for a directory.
		for _, pending := range []byte{1, 0} {
			exchange(buildSetInfo(session, tree, first, wire.FileDispositionInformation, []byte{pending}))
			for index, id := range [][16]byte{first, second} {
				standard := wire.FileStandardInformation{
					AllocationSize: uint64(stat.Size()), EndOfFile: uint64(stat.Size()), NumberOfLinks: 1,
				}
				if index == 0 {
					standard.DeletePending = pending
				}
				if stat.IsDir() {
					standard.Directory = 1
				}
				for _, class := range []byte{wire.FileStandardInfoClass, wire.FileAllInformation} {
					body := exchange(buildQueryInfo(session, tree, id, class))
					offset, size := 8, 24
					if class == wire.FileAllInformation {
						offset, size = 48, 84
						if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
							size = 100
						}
					}
					if len(body) != 8+size || !bytes.Equal(body[offset:offset+24], standard.Append(nil)) {
						t.Fatalf("%s open %d class %d disposition %d: %x", name, index, class, pending, body)
					}
				}
			}
		}
		exchange(buildClose(session, tree, second))
		exchange(buildClose(session, tree, first))
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("after clearing disposition and closing %s: %v", name, err)
		}
	}
}
