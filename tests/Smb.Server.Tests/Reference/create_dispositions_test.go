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
	t.Run("parent-component", func(t *testing.T) {
		dir, err := os.MkdirTemp(root, "create-parent-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		parent := filepath.Join(dir, "file")
		if err := os.WriteFile(parent, []byte(seed), 0600); err != nil {
			t.Fatal(err)
		}
		for _, ancestor := range []string{"file", "missing"} {
			// A failed Unix path traversal returns ENOTDIR for a file and ENOENT
			// for a missing parent. Windows uses ERROR_PATH_NOT_FOUND for both.
			want := uint32(wire.StatusObjectNameNotFound)
			if ancestor == "file" && runtime.GOOS != "windows" {
				want = wire.StatusAccessDenied
			}
			name := filepath.Base(dir) + "/" + ancestor + "/leaf"
			for disposition := uint32(0); disposition <= wire.FileOverwriteIf; disposition++ {
				for _, options := range []uint32{0, wire.FileDirectoryFile} {
					req := buildCreate(session, tree, name, disposition)
					binary.LittleEndian.PutUint32(req[wire.HeaderSize+40:], options)
					h, reply := exchange(t, req)
					if h.Status != want || !bytes.Equal(reply[wire.HeaderSize:], []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
						t.Errorf("%s disposition %d options %x: status %x, want %x, body %x", ancestor, disposition, options, h.Status, want, reply[wire.HeaderSize:])
					}
				}
			}
		}
		if got, err := os.ReadFile(parent); err != nil || string(got) != seed {
			t.Fatalf("parent file changed: %q %v", got, err)
		}
	})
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
		if runtime.GOOS == "linux" {
			t.Run("directory-option/"+tc.name, func(t *testing.T) {
				checkDirectoryCreate(t, root, session, tree, tc.disposition, tc.action, exchange)
			})
		}
	}
}

func checkDirectoryCreate(t *testing.T, root string, session uint64, tree, disposition, action uint32,
	exchange func(*testing.T, []byte) (wire.Header, []byte)) {
	t.Helper()
	dir, err := os.MkdirTemp(root, "directory-create-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	const seed = "seed"
	for _, initial := range []string{"absent", "directory", "file"} {
		t.Run(initial, func(t *testing.T) {
			path := filepath.Join(dir, initial)
			wantData := seed
			switch initial {
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "child"), []byte(seed), 0600); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := os.WriteFile(path, []byte(seed), 0600); err != nil {
					t.Fatal(err)
				}
			}

			wantStatus := uint32(wire.StatusSuccess)
			switch disposition {
			case wire.FileOpen:
				if initial == "absent" && os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
					wantStatus = wire.StatusObjectNameNotFound
				}
			case wire.FileCreate:
				if initial != "absent" || os.Getenv("SMB_FIXTURE_SERVER") != "managed" {
					wantStatus = wire.StatusObjectNameCollision
				}
			case wire.FileSupersede, wire.FileOverwrite, wire.FileOverwriteIf:
				if initial == "file" {
					wantData = ""
				} else {
					wantStatus = wire.StatusAccessDenied
				}
			}
			req := buildCreate(session, tree, filepath.Base(dir)+"/"+initial, disposition)
			endian := binary.LittleEndian
			endian.PutUint32(req[88:], 0x0012019f) // Read and write access.
			endian.PutUint32(req[96:], 7)          // Share read, write and delete.
			endian.PutUint32(req[104:], wire.FileDirectoryFile)
			h, reply := exchange(t, req)
			if h.Status != wantStatus {
				t.Fatalf("CREATE returned %#x, want %#x", h.Status, wantStatus)
			}

			// The pinned server leaves the new directory behind when it reports a collision.
			info, err := os.Stat(path)
			if wantStatus == wire.StatusObjectNameNotFound {
				if !os.IsNotExist(err) {
					t.Fatalf("opening a missing directory left an entry: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			isDir := initial != "file"
			if info.IsDir() != isDir {
				t.Fatalf("disk entry mode %v, want directory=%t", info.Mode(), isDir)
			}
			if h.Status == wire.StatusSuccess {
				checkDirectoryCreateHandle(t, session, tree, initial, wantData, info.Size(), action, reply, exchange)
			}
			if isDir {
				children, err := os.ReadDir(path)
				if err != nil {
					t.Fatal(err)
				}
				if initial == "directory" {
					if len(children) != 1 || children[0].Name() != "child" {
						t.Fatalf("existing directory entries changed: %v", children)
					}
					data, err := os.ReadFile(filepath.Join(path, "child"))
					if err != nil || string(data) != seed {
						t.Fatalf("child data %q, error %v", data, err)
					}
				} else if len(children) != 0 {
					t.Fatalf("new directory entries: %v", children)
				}
			} else {
				data, err := os.ReadFile(path)
				if err != nil || string(data) != wantData {
					t.Fatalf("disk data %q, want %q (error %v)", data, wantData, err)
				}
			}
		})
	}
}

func checkDirectoryCreateHandle(t *testing.T, session uint64, tree uint32, initial, wantData string, size int64,
	action uint32, reply []byte, exchange func(*testing.T, []byte) (wire.Header, []byte)) {
	t.Helper()
	endian := binary.LittleEndian
	attributes := uint32(0x10)
	if initial == "file" {
		attributes = 0x20
	}
	if len(reply) < 144 || endian.Uint32(reply[68:]) != action || endian.Uint32(reply[120:]) != attributes ||
		endian.Uint64(reply[104:]) != uint64(size) || endian.Uint64(reply[112:]) != uint64(size) {
		t.Fatalf("CREATE metadata does not match attributes %#x, size %d, action %d", attributes, size, action)
	}
	id := [16]byte(reply[128:144])
	var h wire.Header
	if initial != "file" {
		h, reply = exchange(t, buildQueryDirectory(session, tree, id, "*"))
		if initial == "directory" {
			if h.Status != wire.StatusSuccess || len(reply) < 72 {
				t.Fatalf("QUERY_DIRECTORY returned %#x", h.Status)
			}
			names := parseDirInfoNames(reply[72:])
			if len(names) != 1 || names[0] != "child" {
				t.Fatalf("QUERY_DIRECTORY returned %v, want child", names)
			}
		} else if h.Status != wire.StatusNoMoreFiles {
			t.Fatalf("empty directory query returned %#x", h.Status)
		}
	} else {
		h, reply = exchange(t, buildRead(session, tree, id, 0, 4))
		if wantData == "" {
			if h.Status != wire.StatusEndOfFile {
				t.Fatalf("READ returned %#x, want end of file", h.Status)
			}
		} else if h.Status != wire.StatusSuccess || len(reply) < 80 || string(reply[80:]) != wantData {
			t.Fatalf("READ returned %#x, want %q", h.Status, wantData)
		}
		h, _ = exchange(t, buildWrite(session, tree, id, 0, []byte("!")))
		if h.Status != wire.StatusAccessDenied {
			t.Fatalf("WRITE on read-only handle returned %#x", h.Status)
		}
	}
	h, _ = exchange(t, buildClose(session, tree, id))
	if h.Status != wire.StatusSuccess {
		t.Fatalf("CLOSE returned %#x", h.Status)
	}
}
