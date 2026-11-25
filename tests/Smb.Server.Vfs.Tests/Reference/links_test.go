package vfs

import (
	"context"
	"errors"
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
	aliasDirectory := open("alias-tree")
	if info, err := aliasDirectory.Stat(ctx); err != nil || info.Name != "alias-tree" || !info.IsDir {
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
	child := filepath.Join(root, "tree", "child.txt")
	if err := os.WriteFile(child, []byte{4}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := backend.Remove(ctx, "alias-tree/child.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(child); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("child after remove: %v", err)
	}
	if err := aliasDirectory.(Renamer).Rename(ctx, "renamed-tree", false); err != nil {
		t.Fatal(err)
	}
	if info, err := aliasDirectory.Stat(ctx); err != nil || info.Name != "alias-tree" || !info.IsDir {
		t.Fatalf("directory alias stat after rename: %+v, %v", info, err)
	}
	var listErr error
	for _, err := range aliasDirectory.Enumerate(ctx, "*") {
		listErr = err
	}
	if !errors.Is(listErr, os.ErrNotExist) {
		t.Fatalf("directory alias listing after rename: %v", listErr)
	}
}
