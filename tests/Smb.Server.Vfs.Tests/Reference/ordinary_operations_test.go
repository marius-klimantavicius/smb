package vfs_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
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

func TestPortPipeReadStatus(t *testing.T) {
	ctx := context.Background()
	backend := vfs.NewPipeBackend()
	backend.Register("echo", func(input []byte) []byte { return input })
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "echo", Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 2)
	if n, err := handle.Read(ctx, 0, buffer); n != 0 || err != nil {
		t.Fatalf("idle pipe read = %d, %v", n, err)
	}
	if n, err := handle.Write(ctx, 0, []byte{1}); n != 1 || err != nil {
		t.Fatalf("pipe write = %d, %v", n, err)
	}
	if n, err := handle.Read(ctx, 0, buffer); n != 1 || err != nil || buffer[0] != 1 {
		t.Fatalf("short pipe read = %d, %v, %v", n, err, buffer)
	}
	if err := handle.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := handle.Read(ctx, 0, buffer); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("closed pipe read = %d, %v", n, err)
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
