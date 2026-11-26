package vfs_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortLocalPatternDiagnostic(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "entry"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := backend.Open(ctx, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close(ctx)
	for _, err := range dir.Enumerate(ctx, "[é\"\t\n") {
		if !errors.Is(err, filepath.ErrBadPattern) || err.Error() != "vfs: bad search pattern \"[é\\\"\\t\\n\": syntax error in pattern" {
			t.Fatalf("unexpected pattern error: %v", err)
		}
		return
	}
	t.Fatal("expected a pattern error")
}

func TestPortLocalPartialTimestamps(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	const name = "timestamps"
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: name, Disposition: vfs.DispositionOverwriteIf})
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close(ctx)
	write := time.Unix(1704164645, 123456789)
	access := time.Unix(1704161045, 0)
	path := filepath.Join(root, name)
	if err := os.Chtimes(path, access, write); err != nil {
		t.Fatal(err)
	}
	initial, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	want := initial.ModTime()
	setter := handle.(vfs.SetInfoer)
	for _, update := range []*vfs.SetInfoRequest{{LastAccessTime: &access}, {CreationTime: &access}} {
		if err := setter.SetInfo(ctx, update); err != nil {
			t.Fatal(err)
		}
		info, err := handle.Stat(ctx)
		if err != nil || !info.CreationTime.Equal(want) || !info.LastAccess.Equal(want) || !info.LastWrite.Equal(want) {
			t.Fatalf("metadata after partial update = %+v, %v, want %v", info, err, want)
		}
	}
	dir, err := backend.Open(ctx, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close(ctx)
	var found bool
	for info, err := range dir.Enumerate(ctx, name) {
		if err != nil || info.Name != name || !info.LastWrite.Equal(want) {
			t.Fatalf("listing = %+v, %v, want %v", info, err, want)
		}
		found = true
	}
	if !found {
		t.Fatal("file absent from directory listing")
	}
	t.Logf("mtime before and after both partial updates = %d.%09d", want.Unix(), want.Nanosecond())
}

func TestPortLocalReadOnlyFileMutations(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux")
	}
	ctx := t.Context()
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		disposition uint32
		createDir   bool
		contents    string
	}{
		{"create", vfs.DispositionCreate, false, ""},
		{"supersede", vfs.DispositionSupersede, false, ""},
		{"existing", vfs.DispositionOpen, true, "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(root, tc.name)
			if tc.createDir {
				if err := os.WriteFile(path, []byte(tc.contents), 0400); err != nil {
					t.Fatal(err)
				}
			}
			handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "./" + tc.name, Disposition: tc.disposition, CreateDir: tc.createDir})
			if err != nil {
				t.Fatal(err)
			}
			defer handle.Close(ctx)
			renamed := path + "-renamed"
			if err := os.Rename(path, renamed); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, len(tc.contents)+1)
			if n, err := handle.Read(ctx, 0, buffer); n != len(tc.contents) || !errors.Is(err, io.EOF) || string(buffer[:n]) != tc.contents || buffer[n] != 0 {
				t.Fatalf("read = %d, %v, %v", n, err, buffer)
			}
			if n, err := handle.Write(ctx, 0, nil); n != 0 || err != nil {
				t.Fatalf("empty write = %d, %v", n, err)
			}
			checkError := func(err error, operation string, errno syscall.Errno) {
				t.Helper()
				var pathErr *os.PathError
				if !errors.Is(err, errno) || !errors.As(err, &pathErr) || pathErr.Op != operation || pathErr.Path != path {
					t.Fatalf("unexpected %s error: %v", operation, err)
				}
			}
			for _, offset := range []int64{0, 1<<63 - 1} {
				n, err := handle.Write(ctx, offset, []byte("x"))
				if n != 0 {
					t.Fatalf("write at %d = %d, %v", offset, n, err)
				}
				checkError(err, "write", syscall.EBADF)
				t.Logf("write at %d = %d, %v", offset, n, err)
			}
			before, err := os.Stat(renamed)
			if err != nil {
				t.Fatal(err)
			}
			setter := handle.(vfs.SetInfoer)
			mtime := before.ModTime().Add(-24 * time.Hour)
			attributes := uint32(0x02)
			for _, length := range []int64{-1, 0, 1} {
				err := setter.SetInfo(ctx, &vfs.SetInfoRequest{EndOfFile: &length, LastWriteTime: &mtime, Attributes: &attributes})
				checkError(err, "truncate", syscall.EINVAL)
				t.Logf("length %d = %v", length, err)
			}
			after, err := os.Stat(renamed)
			if err != nil || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
				t.Fatalf("unexpected metadata after failed truncates: %v, %v", after, err)
			}
			if disk, err := os.ReadFile(renamed); err != nil || string(disk) != tc.contents {
				t.Fatalf("disk = %q, %v", disk, err)
			}
		})
	}
}

func TestPortLocalReadAndMkdir(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	open := func(path string, disposition uint32) vfs.Handle {
		t.Helper()
		handle, err := backend.Open(ctx, vfs.OpenOptions{Path: path, Disposition: disposition})
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	if _, err := backend.Open(ctx, vfs.OpenOptions{Path: "outer/inner", Disposition: vfs.DispositionOpen, CreateDir: true}); !os.IsNotExist(err) {
		t.Fatalf("directory open with missing parent: %v", err)
	}
	if err := backend.Mkdir(ctx, "outer/inner"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{"outer", "outer/inner"} {
			info, err := os.Stat(filepath.Join(root, filepath.FromSlash(path)))
			if err != nil || info.Mode().Perm()&0022 != 0 {
				t.Fatalf("%s mode = %v, %v", path, info, err)
			}
		}
	}

	dir := open("outer/inner", vfs.DispositionOpen)
	if n, err := dir.Read(ctx, 0, nil); n != 0 || err != nil {
		t.Fatalf("empty directory read = %d, %v", n, err)
	}
	if n, err := dir.Write(ctx, 0, nil); n != 0 || err != nil {
		t.Fatalf("empty directory write = %d, %v", n, err)
	}
	if err := dir.Close(ctx); err != nil {
		t.Fatal(err)
	}

	const name = "outer/inner/data"
	file := open(name, vfs.DispositionCreate)
	if n, err := file.Write(ctx, 0, nil); n != 0 || err != nil {
		t.Fatalf("empty read-only write = %d, %v", n, err)
	}
	if err := file.Close(ctx); err != nil {
		t.Fatal(err)
	}
	file = open(name, vfs.DispositionOpen)
	if n, err := file.Write(ctx, 0, []byte{1, 2, 3}); n != 3 || err != nil {
		t.Fatalf("write = %d, %v", n, err)
	}
	for _, tc := range []struct {
		offset  int64
		size, n int
		err     error
	}{{0, 3, 3, nil}, {1, 3, 2, io.EOF}, {3, 3, 0, io.EOF}, {3, 0, 0, nil}} {
		if n, err := file.Read(ctx, tc.offset, make([]byte, tc.size)); n != tc.n || !errors.Is(err, tc.err) {
			t.Fatalf("read at %d with size %d = %d, %v", tc.offset, tc.size, n, err)
		}
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		path := filepath.Join(root, filepath.FromSlash(name))
		checkOffset := func(operation string, n int, err error) {
			t.Helper()
			var pathErr *os.PathError
			if n != 0 || !errors.As(err, &pathErr) || pathErr.Op != operation || pathErr.Path != path || pathErr.Err.Error() != "negative offset" {
				t.Fatalf("%s at negative offset = %d, %v", operation, n, err)
			}
		}
		for _, buffer := range [][]byte{nil, {0xa5}} {
			n, err := file.Read(canceled, -1, buffer)
			checkOffset("readat", n, err)
			n, err = file.Write(canceled, -1, buffer)
			checkOffset("writeat", n, err)
			if len(buffer) > 0 && buffer[0] != 0xa5 {
				t.Fatalf("buffer changed: %v", buffer)
			}
		}
	}
	if err := file.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := backend.CopyChunk(ctx, name, 2, 0, 2); !errors.Is(err, io.EOF) {
		t.Fatalf("partial copy: %v", err)
	}
	copied, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil || len(copied) != 3 || copied[0] != 3 {
		t.Fatalf("partial copy data = %v, %v", copied, err)
	}
	count := 0
	for entry, err := range dir.Enumerate(ctx, "*") {
		if err != nil || entry.Name != "data" {
			t.Fatalf("enumerate after close: %v, %v", entry, err)
		}
		count++
	}
	if count != 1 {
		t.Fatalf("enumerate after close yielded %d entries", count)
	}
	for range 2 {
		if err := backend.Remove(ctx, "outer"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPortRecursivePathComponents(t *testing.T) {
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "share")
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(backend.Mkdir(ctx, ""))
	check(backend.Mkdir(ctx, ""))
	check(os.WriteFile(filepath.Join(root, "marker"), []byte("keep"), 0600))
	check(backend.Remove(ctx, "missing/parent/leaf"))
	if _, err := os.Stat(filepath.Join(root, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing parent after removal: %v", err)
	}
	check(backend.Mkdir(ctx, "nested/parent/leaf"))
	check(backend.Mkdir(ctx, "nested/parent/leaf"))
	check(os.WriteFile(filepath.Join(root, "nested", "parent", "leaf", "file"), []byte("payload"), 0600))
	check(backend.Remove(ctx, "nested/parent"))
	check(backend.Remove(ctx, "nested/parent"))
	entries, err := os.ReadDir(filepath.Join(root, "nested"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("nested directory entries: %v, %v", entries, err)
	}
	for _, path := range []string{"marker", "marker/child", "marker/child/leaf"} {
		if err := backend.Mkdir(ctx, path); !errors.Is(err, syscall.ENOTDIR) {
			t.Errorf("Mkdir(%q): %v, want ENOTDIR", path, err)
		}
	}
	for _, path := range []string{"marker/child", "marker/child/leaf"} {
		if _, err := backend.Open(ctx, vfs.OpenOptions{Path: path, Disposition: vfs.DispositionOpen}); !errors.Is(err, syscall.ENOTDIR) {
			t.Errorf("Open(%q): %v, want ENOTDIR", path, err)
		}
		for _, length := range []int64{0, 1} {
			if err := backend.CopyChunk(ctx, path, 0, 1, length); !errors.Is(err, syscall.ENOTDIR) {
				t.Errorf("CopyChunk(%q, length=%d): %v, want ENOTDIR", path, length, err)
			}
		}
		err := backend.Remove(ctx, path)
		if runtime.GOOS == "windows" {
			check(err)
		} else if !errors.Is(err, syscall.ENOTDIR) {
			t.Errorf("Remove(%q): %v, want ENOTDIR", path, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(root, "marker")); err != nil || string(data) != "keep" {
		t.Fatalf("marker after operations: %q, %v", data, err)
	}
	check(backend.Remove(ctx, "marker"))
	check(backend.Remove(ctx, "marker"))
	entries, err = os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != "nested" {
		t.Fatalf("share entries: %v, %v", entries, err)
	}
	// The Go backend allows removal of its root. This root is a disposable subdirectory.
	check(backend.Remove(ctx, ""))
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat after root removal: %v", err)
	}
}

func TestPortCopyChunkOverlap(t *testing.T) {
	const chunk = 65536
	seed := make([]byte, chunk+8)
	for i := range seed {
		seed[i] = byte(i % 251)
	}
	block := seed[:chunk]
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name             string
		initial          []byte
		from, to, length int64
		wantErr          error
		wantPieces       [][]byte
	}{
		{"forward-overlap", seed, 0, 3, chunk + 3, nil, [][]byte{seed[:3], block, seed[chunk-3 : chunk], seed[chunk+6:]}},
		{"backward-overlap", seed, 3, 0, chunk + 3, nil, [][]byte{seed[3 : chunk+6], seed[chunk+3:]}},
		{"partial-final-read", seed, 4, 0, chunk + 8, io.EOF, [][]byte{seed[4:], seed[chunk+4:]}},
		{"append-full-blocks", block, 0, chunk, 2*chunk + 3, nil, [][]byte{block, block, block, block[:3]}},
		{"append-short-read", seed[:3], 0, 3, 6, io.EOF, [][]byte{seed[:3], seed[:3]}},
		{"zero-length", seed[:3], 19, 24, 0, nil, [][]byte{seed[:3]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(root, tc.name)
			if err := os.WriteFile(path, tc.initial, 0600); err != nil {
				t.Fatal(err)
			}
			observer, err := backend.Open(ctx, vfs.OpenOptions{Path: tc.name, Disposition: vfs.DispositionOpen})
			if err != nil {
				t.Fatal(err)
			}
			defer observer.Close(ctx)
			if err := backend.CopyChunk(ctx, tc.name, tc.from, tc.to, tc.length); !errors.Is(err, tc.wantErr) {
				t.Fatalf("copy returned %v, want %v", err, tc.wantErr)
			}
			want := bytes.Join(tc.wantPieces, nil)
			stat, err := observer.Stat(ctx)
			if err != nil || stat.Size != int64(len(want)) {
				t.Fatalf("observer size = %d, %v, want %d", stat.Size, err, len(want))
			}
			visible := make([]byte, len(want))
			if n, err := observer.Read(ctx, 0, visible); err != nil || n != len(want) || !bytes.Equal(visible, want) {
				t.Fatalf("observer read = %d, %v, bytes match = %t", n, err, bytes.Equal(visible, want))
			}
			if disk, err := os.ReadFile(path); err != nil || !bytes.Equal(disk, want) {
				t.Fatalf("disk read = %d bytes, %v, want %d matching bytes", len(disk), err, len(want))
			}
		})
	}
	if err := backend.CopyChunk(t.Context(), "missing", 19, 24, 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("zero length on missing file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat after zero length copy on missing file: %v", err)
	}

	path := filepath.Join(root, "read-only")
	if err := os.WriteFile(path, []byte{17}, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0600)
	probe, openErr := os.OpenFile(path, os.O_WRONLY, 0)
	if openErr == nil {
		probe.Close()
	} else if !errors.Is(openErr, os.ErrPermission) {
		t.Fatal(openErr)
	}
	for _, length := range []int64{0, 1} {
		var want error
		if openErr != nil {
			want = os.ErrPermission
		} else if length > 0 {
			want = io.EOF
		}
		if err := backend.CopyChunk(t.Context(), "read-only", 1, 0, length); !errors.Is(err, want) {
			t.Fatalf("read-only copy length %d: %v, want %v", length, err, want)
		}
	}
	if disk, err := os.ReadFile(path); err != nil || !bytes.Equal(disk, []byte{17}) {
		t.Fatalf("read-only contents = %v, %v", disk, err)
	}
}

func TestPortPipeReadStatus(t *testing.T) {
	ctx := context.Background()
	backend := vfs.NewPipeBackend()
	backend.Register("echo", func(input []byte) []byte {
		reply := make([]byte, len(input))
		for i, value := range input {
			reply[len(input)-1-i] = value
		}
		return reply
	})
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "echo", Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	write := func(offset int64, input []byte) {
		t.Helper()
		if n, err := handle.Write(ctx, offset, input); n != len(input) || err != nil {
			t.Fatalf("pipe write at %d = %d, %v, want %d bytes", offset, n, err, len(input))
		}
	}
	read := func(offset int64, size int, want []byte) {
		t.Helper()
		buffer := make([]byte, size)
		if n, err := handle.Read(ctx, offset, buffer); n != len(want) || err != nil || !bytes.Equal(buffer[:n], want) {
			t.Fatalf("pipe read at %d = %d, %v into %v, want %v", offset, n, err, buffer, want)
		}
	}
	read(900, 2, nil)
	write(700, []byte{1})
	write(600, []byte{8, 9, 10})
	read(123, 1, []byte{10})

	write(5, []byte{4, 5, 6})
	shorter := []byte{7}
	write(4, shorter)
	shorter[0] = 99
	read(3, 0, nil)
	read(2, 2, []byte{9, 8})
	read(1, 2, []byte{7})
	read(0, 2, nil)
	if got := handle.(vfs.PipeProcessor).ProcessPipe(ctx, []byte{1, 2}); !bytes.Equal(got, []byte{2, 1}) {
		t.Fatalf("pipe transceive = %v, want [2 1]", got)
	}

	if err := handle.Close(ctx); err != nil {
		t.Fatal(err)
	}
	write(0, []byte{5})
	if n, err := handle.Read(ctx, 0, make([]byte, 2)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("closed pipe read = %d, %v", n, err)
	}
}

func TestPortPipeHandlerReplacement(t *testing.T) {
	ctx := t.Context()
	backend := vfs.NewPipeBackend()
	open := func() vfs.Handle {
		t.Helper()
		h, err := backend.Open(ctx, vfs.OpenOptions{Path: `\PIPE\service`, Disposition: vfs.DispositionOpen})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	originalCalls, replacementCalls := 0, 0
	reply := []byte{10, 20}
	backend.Register("service", func(input []byte) []byte {
		if !bytes.Equal(input, []byte{7}) {
			t.Fatalf("original callback received %v", input)
		}
		originalCalls++
		return reply
	})
	original := open()
	info, err := original.Stat(ctx)
	if err != nil || info.Name != "service" || info.Size != 0 || info.IsDir || info.Attributes != 0 ||
		info.CreationTime.IsZero() || info.LastWrite.Before(info.CreationTime) ||
		info.LastAccess.Before(info.LastWrite) || info.ChangeTime.Before(info.LastAccess) {
		t.Fatalf("initial stat = %+v, %v", info, err)
	}
	request := []byte{7}
	if n, err := original.Write(ctx, 17, request); n != 1 || err != nil {
		t.Fatalf("write = %d, %v", n, err)
	}
	backend.Register("service", func(input []byte) []byte {
		replacementCalls++
		input[0]++
		return input
	})
	replacement := open()
	request[0] = 8
	if got := replacement.(vfs.PipeProcessor).ProcessPipe(ctx, request); !bytes.Equal(got, []byte{9}) || request[0] != 8 {
		t.Fatalf("direct reply = %v, caller input = %v", got, request)
	}
	if err := replacement.Close(ctx); err != nil {
		t.Fatal(err)
	}

	read := func(offset int64, size int, want []byte) {
		t.Helper()
		out := make([]byte, size)
		n, err := original.Read(ctx, offset, out)
		if n != len(want) || err != nil || !bytes.Equal(out[:n], want) {
			t.Fatalf("read at %d = %d, %v into %v, want %v", offset, n, err, out, want)
		}
	}
	if originalCalls != 0 || replacementCalls != 1 {
		t.Fatalf("callback counts before queued read = %d, %d", originalCalls, replacementCalls)
	}
	read(99, 0, nil)
	if originalCalls != 1 {
		t.Fatalf("original callback count after empty read = %d", originalCalls)
	}
	read(64, 1, []byte{10})
	reply[1] = 21
	read(3, 1, []byte{21})
	read(0, 1, nil)
	if originalCalls != 1 || replacementCalls != 1 {
		t.Fatalf("final callback counts = %d, %d", originalCalls, replacementCalls)
	}
	if err := original.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := original.Stat(ctx); err != nil || got != info {
		t.Fatalf("stat after close = %+v, %v, want %+v", got, err, info)
	}
}

func TestPortPipeResponsePresence(t *testing.T) {
	ctx := t.Context()
	backend := vfs.NewPipeBackend()
	var reply []byte
	backend.Register("service", func(input []byte) []byte {
		input[0]++
		return reply
	})
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "service"})
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close(ctx)
	pipe := handle.(vfs.PipeProcessor)
	request := []byte{7}
	if pipe.ProcessPipe(ctx, request) != nil {
		t.Fatal("expected nil response")
	}
	reply = []byte{}
	if got := pipe.ProcessPipe(ctx, request); got == nil || len(got) != 0 {
		t.Fatal("expected non-nil empty response")
	}
	reply = []byte{9}
	got := pipe.ProcessPipe(ctx, request)
	if len(got) != 1 || &got[0] != &reply[0] || request[0] != 7 {
		t.Fatal("unexpected response storage or caller input")
	}
}

func TestPortPipeInputOwnership(t *testing.T) {
	ctx := t.Context()
	backend := vfs.NewPipeBackend()
	var received []byte
	backend.Register("echo", func(input []byte) []byte {
		received = input
		if len(input) != 0 {
			input[0]++
		}
		return input
	})

	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "echo", Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close(ctx)
	pipe := handle.(vfs.PipeProcessor)
	storage := []byte{6, 7, 8, 9}
	request := storage[1:3]
	first := pipe.ProcessPipe(ctx, request)
	if !bytes.Equal(first, []byte{8, 8}) || len(received) != len(request) || &first[0] != &received[0] ||
		!bytes.Equal(storage, []byte{6, 7, 8, 9}) {
		t.Fatalf("first reply = %v, callback input = %v, caller storage = %v", first, received, storage)
	}
	retained := received
	storage[2] = 42
	retained[0] = 0xa5
	if !bytes.Equal(first, []byte{0xa5, 8}) || storage[1] != 7 {
		t.Fatalf("retained reply = %v, caller storage = %v", first, storage)
	}
	second := pipe.ProcessPipe(ctx, request)
	if !bytes.Equal(second, []byte{8, 42}) || len(received) != len(request) || &second[0] != &received[0] ||
		!bytes.Equal(first, []byte{0xa5, 8}) || storage[1] != 7 {
		t.Fatalf("second reply = %v, first reply = %v, caller storage = %v", second, first, storage)
	}

	for _, input := range [][]byte{{}, nil} {
		received = retained
		if reply := pipe.ProcessPipe(ctx, input); reply != nil || received != nil {
			t.Fatalf("empty request (nil=%t) produced callback input %#v and reply %#v", input == nil, received, reply)
		}
	}
}

func TestPortPipeBufferedRequestPresence(t *testing.T) {
	ctx := t.Context()
	backend := vfs.NewPipeBackend()
	var requests [][]byte
	backend.Register("echo", func(input []byte) []byte {
		requests = append(requests, input)
		return input
	})
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close(ctx)
	write := func(input []byte) {
		t.Helper()
		if n, err := handle.Write(ctx, 0, input); n != len(input) || err != nil {
			t.Fatalf("write = %d, %v, want %d bytes", n, err, len(input))
		}
	}
	read := func(want []byte, wantCalls int) {
		t.Helper()
		out := make([]byte, 1)
		n, err := handle.Read(ctx, 0, out)
		if n != len(want) || err != nil || !bytes.Equal(out[:n], want) || len(requests) != wantCalls {
			t.Fatalf("read = %d, %v into %v after %d calls, want %v after %d calls", n, err, out, len(requests), want, wantCalls)
		}
	}

	read(nil, 0)
	for _, input := range [][]byte{{}, nil} {
		write(input)
		read(nil, len(requests)+1)
		if got := requests[len(requests)-1]; got != nil {
			t.Fatalf("empty write on a fresh buffer passed %#v", got)
		}
		write([]byte{7, 8})
		write(input)
		read(nil, len(requests)+1)
		if got := requests[len(requests)-1]; got == nil || len(got) != 0 {
			t.Fatalf("empty write over pending bytes passed %#v", got)
		}
	}
	request := []byte{7, 8}
	write(request)
	request[0] = 9
	read([]byte{7}, 5)
	requests[4][1] = 10
	read([]byte{10}, 5)
	if request[1] != 8 {
		t.Fatalf("caller storage after mutating the echoed request = %v", request)
	}
	write(nil)
	read(nil, 6)
	read(nil, 6)
	if requests[5] != nil || !bytes.Equal(requests[4], []byte{7, 10}) {
		t.Fatalf("callback inputs after detaching the write buffer = %#v", requests[4:])
	}
}

func TestPortMissingPipeNames(t *testing.T) {
	backend := vfs.NewPipeBackend()
	for _, tc := range []struct{ path, quoted string }{
		{`\PIPE\Echo`, `"Echo"`},
		{`\PIPE\folder\missing`, `"folder\\missing"`},
		{"say\"hi\t\n", `"say\"hi\t\n"`},
		{"é-📄-\u00a0-\u200b", `"é-📄-\u00a0-\u200b"`},
	} {
		_, err := backend.Open(context.Background(), vfs.OpenOptions{Path: tc.path})
		if err == nil || err.Error() != "vfs: pipe "+tc.quoted+" not found" {
			t.Errorf("opening %q: got %v", tc.path, err)
		}
	}
}
