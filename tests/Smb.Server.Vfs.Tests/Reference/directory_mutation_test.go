package vfs_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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
