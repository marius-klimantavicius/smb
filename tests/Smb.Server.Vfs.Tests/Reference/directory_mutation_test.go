package vfs_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortDirectoryEntryMetadataTiming(t *testing.T) {
	root := t.TempDir()
	write := func(name, contents string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"c", "b", "a"} {
		write(name, "1")
	}
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	directory, err := backend.Open(ctx, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close(ctx)

	listing := directory.Enumerate(ctx, "*")
	read := func(afterFirst func()) []string {
		t.Helper()
		var entries []string
		for entry, err := range listing {
			if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, fmt.Sprintf("%s:%d", entry.Name, entry.Size))
			if len(entries) == 1 && afterFirst != nil {
				afterFirst()
			}
		}
		return entries
	}
	first := read(func() {
		write("b", "123")
		if err := os.Remove(filepath.Join(root, "c")); err != nil {
			t.Fatal(err)
		}
		write("d", "1234")
	})
	second := read(nil)
	t.Logf("first %v, second %v", first, second)
	want := []string{"a:1", "b:3"}
	if runtime.GOOS == "windows" {
		want = []string{"a:1", "b:1", "c:1"}
	}
	if !slices.Equal(first, want) || !slices.Equal(second, []string{"a:1", "b:3", "d:4"}) {
		t.Fatal("unexpected directory entry metadata")
	}
}

func TestPortDirectoryEnumerationPathErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("checks Unix errno")
	}
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "entry")
	if err := os.WriteFile(path, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "entry", Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close(ctx)

	listing := handle.Enumerate(ctx, "*")
	checkError := func(want error) {
		t.Helper()
		var results []error
		for _, err := range listing {
			results = append(results, err)
		}
		if len(results) != 1 || !errors.Is(results[0], want) {
			t.Fatalf("enumeration errors = %v, want one %v", results, want)
		}
	}
	checkError(syscall.ENOTDIR)
	if err := os.Rename(path, filepath.Join(root, "renamed")); err != nil {
		t.Fatal(err)
	}
	checkError(syscall.ENOENT)

	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "child"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	var names []string
	for entry, err := range listing {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, entry.Name)
	}
	if !slices.Equal(names, []string{"child"}) {
		t.Fatalf("listing after path replacement = %v", names)
	}
	if info, err := handle.Stat(ctx); err != nil || info.IsDir {
		t.Fatalf("original handle stat = %+v, %v", info, err)
	}
}
