package server

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortWindowsRenameCase(t *testing.T) {
	for _, kind := range []string{"file", "directory"} {
		for _, target := range []string{"item", "ITEM"} {
			for _, replace := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/to-%s/replace-%t", kind, target, replace), func(t *testing.T) {
					checkWindowsRenameCase(t, kind == "directory", target, replace)
				})
			}
		}
	}
}

func checkWindowsRenameCase(t *testing.T, directory bool, target string, replace bool) {
	fc, root, session, tree := localDiskFixture(t)
	parent, err := os.MkdirTemp(root, "rename-case-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(parent); err != nil {
			t.Error(err)
		}
	})
	const source, data = "item", "seed"
	path := filepath.Join(parent, source)
	options := uint32(0x40) // FILE_NON_DIRECTORY_FILE
	if directory {
		options = 1 // FILE_DIRECTORY_FILE
		err = os.Mkdir(path, 0700)
	} else {
		err = os.WriteFile(path, []byte(data), 0600)
	}
	if err != nil {
		t.Fatal(err)
	}

	messageID := uint64(3)
	exchange := func(req []byte, status uint32) []byte {
		t.Helper()
		binary.LittleEndian.PutUint64(req[24:], messageID)
		mustWrite(t, fc, req)
		h, reply := readReply(t, fc)
		if h.Command != binary.LittleEndian.Uint16(req[12:]) || h.MessageId != messageID {
			t.Fatalf("unexpected command %d or message ID %d", h.Command, h.MessageId)
		}
		if h.Status != status {
			t.Errorf("command %d: status %#08x, want %#08x", h.Command, h.Status, status)
		}
		messageID++
		return reply
	}
	open := buildCreate(session, tree, filepath.Base(parent)+"/"+source, wire.FileOpen)
	binary.LittleEndian.PutUint32(open[88:], 0x10081) // DELETE, FILE_READ_ATTRIBUTES, FILE_READ_DATA
	binary.LittleEndian.PutUint32(open[96:], 7)       // Share read, write, delete
	binary.LittleEndian.PutUint32(open[104:], options)
	reply := exchange(open, wire.StatusSuccess)
	if len(reply) < 144 {
		t.Fatalf("short CREATE reply (%d bytes)", len(reply))
	}
	id := [16]byte(reply[128:144])
	managed := os.Getenv("SMB_FIXTURE_ENDPOINT") != ""
	name := wire.UTF16ToBytes(filepath.ToSlash(filepath.Join(filepath.Base(parent), target)))
	rename := make([]byte, 20+len(name))
	status := uint32(wire.StatusObjectNameCollision)
	if replace {
		rename[0] = 1
		status = wire.StatusAccessDenied
		if managed {
			status = wire.StatusSuccess
		}
	}
	binary.LittleEndian.PutUint32(rename[16:], uint32(len(name)))
	copy(rename[20:], name)
	reply = exchange(buildSetInfo(session, tree, id, wire.FileRenameInformation, rename), status)
	t.Logf("SET_INFO status %#08x", binary.LittleEndian.Uint32(reply[8:]))

	if !directory {
		reply = exchange(buildRead(session, tree, id, 0, uint32(len(data))), wire.StatusSuccess)
		if len(reply) < 80 || string(reply[80:]) != data {
			t.Fatal("open file ID lost its data")
		}
	} else {
		reply = exchange(buildQueryInfo(session, tree, id, wire.FileStandardInfoClass), wire.StatusSuccess)
		if len(reply) != 96 || reply[93] != 1 {
			t.Fatal("open file ID no longer describes a directory")
		}
	}
	exchange(buildClose(session, tree, id), wire.StatusSuccess)
	expected := source
	if managed && replace {
		expected = target
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 1 || entries[0].Name() != expected || entries[0].IsDir() != directory {
		t.Fatalf("directory entries after CLOSE = %v, %v", entries, err)
	}
}
