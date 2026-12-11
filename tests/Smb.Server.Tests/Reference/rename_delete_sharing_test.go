package server

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortRenameDeleteSharing(t *testing.T) {
	for _, tc := range []struct {
		name              string
		directory, rename bool
		deleteOptions     uint32
	}{
		{name: "rename-file", rename: true},
		{name: "rename-directory", directory: true, rename: true},
		{name: "delete-disposition"},
		{name: "delete-create-option", deleteOptions: wire.FileDeleteOnClose},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc, root, session, tree := localDiskFixture(t)
			const content = "seed"
			source, destination := tc.name, tc.name+"-renamed"
			sourcePath, destinationPath := filepath.Join(root, source), filepath.Join(root, destination)
			if tc.directory {
				if err := os.Mkdir(sourcePath, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(sourcePath, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				os.Remove(sourcePath)
				os.Remove(destinationPath)
			})

			messageID := uint64(3)
			exchange := func(operation string, request []byte, want uint32) []byte {
				binary.LittleEndian.PutUint64(request[24:], messageID)
				messageID++
				mustWrite(t, fc, request)
				header, reply := readReply(t, fc)
				if header.Status != want {
					t.Fatalf("%s: status 0x%08x, want 0x%08x", operation, header.Status, want)
				}
				t.Logf("%s: status 0x%08x", operation, header.Status)
				return reply
			}
			open := func(name string, options, status uint32) (id [16]byte) {
				const readData, writeData, deleteAccess = 1, 2, 0x10000
				const shareReadWriteDelete = 7
				const directoryFile, nonDirectoryFile = 1, 0x40
				access := uint32(readData | writeData | deleteAccess)
				if tc.directory {
					access = readData | deleteAccess
					options |= directoryFile
				} else {
					options |= nonDirectoryFile
				}
				req := buildCreate(session, tree, name, wire.FileOpen)
				binary.LittleEndian.PutUint32(req[88:], access)
				binary.LittleEndian.PutUint32(req[96:], shareReadWriteDelete)
				binary.LittleEndian.PutUint32(req[104:], options)
				reply := exchange("CREATE "+name, req, status)
				if status == wire.StatusSuccess {
					if len(reply) < 144 {
						t.Fatalf("short CREATE reply: %d bytes", len(reply))
					}
					copy(id[:], reply[128:144])
				}
				return id
			}
			close := func(operation string, id [16]byte, status uint32) {
				exchange(operation, buildClose(session, tree, id), status)
			}
			read := func(id [16]byte) {
				reply := exchange("READ preserved content", buildRead(session, tree, id, 0, uint32(len(content))), wire.StatusSuccess)
				if len(reply) < 80 || int(reply[66])+len(content) > len(reply) ||
					binary.LittleEndian.Uint32(reply[68:]) != uint32(len(content)) ||
					string(reply[int(reply[66]):int(reply[66])+len(content)]) != content {
					t.Fatalf("READ reply did not contain %q", content)
				}
			}
			checkPaths := func(present, absent string) {
				if _, err := os.Stat(present); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(absent); !os.IsNotExist(err) {
					t.Fatalf("expected %s to be missing, got %v", absent, err)
				}
			}

			pinnedWindows := runtime.GOOS == "windows" && os.Getenv("SMB_FIXTURE_ENDPOINT") == ""
			sharingStatus := uint32(wire.StatusSuccess)
			if pinnedWindows {
				sharingStatus = wire.StatusAccessDenied
			}
			first := open(source, tc.deleteOptions, wire.StatusSuccess)
			second := open(source, 0, wire.StatusSuccess)
			if tc.rename {
				name := wire.UTF16ToBytes(destination)
				buf := make([]byte, 20+len(name))
				binary.LittleEndian.PutUint32(buf[16:], uint32(len(name)))
				copy(buf[20:], name)
				exchange("RENAME with two handles", buildSetInfo(session, tree, first, wire.FileRenameInformation, buf), sharingStatus)
				if !tc.directory {
					read(second)
				}
				close("CLOSE second handle", second, wire.StatusSuccess)
				if pinnedWindows {
					exchange("RENAME with one handle", buildSetInfo(session, tree, first, wire.FileRenameInformation, buf), sharingStatus)
				}
				close("CLOSE first handle", first, wire.StatusSuccess)
				if pinnedWindows {
					checkPaths(sourcePath, destinationPath)
					if !tc.directory {
						open(destination, 0, wire.StatusObjectNameNotFound)
					}
				} else {
					checkPaths(destinationPath, sourcePath)
					source = destination
				}
				reopened := open(source, 0, wire.StatusSuccess)
				if !tc.directory {
					read(reopened)
				}
				close("CLOSE reopened handle", reopened, wire.StatusSuccess)
				return
			}

			if tc.deleteOptions == 0 {
				exchange("mark delete on close", buildSetInfo(session, tree, first, wire.FileDispositionInformation, []byte{1}), wire.StatusSuccess)
			}
			close("CLOSE delete-pending handle", first, sharingStatus)
			close("CLOSE retired handle again", first, wire.StatusInvalidHandle)
			read(second)
			if pinnedWindows {
				checkPaths(sourcePath, destinationPath)
				reopened := open(source, 0, wire.StatusSuccess)
				read(reopened)
				close("CLOSE reopened handle", reopened, wire.StatusSuccess)
			} else {
				open(source, 0, wire.StatusObjectNameNotFound)
			}
			close("CLOSE surviving handle", second, wire.StatusSuccess)
			if pinnedWindows {
				checkPaths(sourcePath, destinationPath)
				retry := open(source, wire.FileDeleteOnClose, wire.StatusSuccess)
				close("CLOSE sole delete-pending handle", retry, wire.StatusSuccess)
			}
			open(source, 0, wire.StatusObjectNameNotFound)
			if _, err := os.Stat(sourcePath); !os.IsNotExist(err) {
				t.Fatalf("expected removal of %s, got %v", sourcePath, err)
			}
		})
	}
}
