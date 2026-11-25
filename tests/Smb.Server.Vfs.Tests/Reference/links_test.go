package vfs

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPortInShareLinkMetadata(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "regular.txt"), []byte{1, 2, 3}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "tree"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("regular.txt", filepath.Join(root, "alias.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("tree", filepath.Join(root, "alias-tree")); err != nil {
		t.Fatal(err)
	}
	backend, err := NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	open := func(name string) Handle {
		h, err := backend.Open(ctx, OpenOptions{Path: name, Disposition: DispositionOpen})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close(ctx) })
		return h
	}
	if info, err := open("alias.txt").Stat(ctx); err != nil || info.Name != "alias.txt" || info.Size != 3 || info.IsDir {
		t.Fatalf("file alias stat: %+v, %v", info, err)
	}
	if info, err := open("alias-tree").Stat(ctx); err != nil || info.Name != "alias-tree" || !info.IsDir {
		t.Fatalf("directory alias stat: %+v, %v", info, err)
	}
	entries := make(map[string]FileInfo)
	for entry, err := range open("").Enumerate(ctx, "*") {
		if err != nil {
			t.Fatal(err)
		}
		entries[entry.Name] = entry
	}
	for link, target := range map[string]string{"alias.txt": "regular.txt", "alias-tree": "tree"} {
		entry, exists := entries[link]
		if !exists || entry.IsDir || (runtime.GOOS == "linux" && entry.Size != int64(len(target))) {
			t.Fatalf("link directory entry: %+v", entry)
		}
	}
}
