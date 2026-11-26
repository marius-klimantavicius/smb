package vfs

import (
	"bytes"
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
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		alias := filepath.Join(root, "alias.txt")
		removed := filepath.Join(root, "aliasz")
		if err := os.Symlink("regular.txt", removed); err != nil {
			t.Fatal(err)
		}
		var seen int
		for entry, err := range open("").Enumerate(ctx, "alias*") {
			if err != nil {
				t.Fatal(err)
			}
			switch seen {
			case 0:
				if entry.Name != "alias-tree" {
					t.Fatalf("first link: %q", entry.Name)
				}
				if err := os.Remove(alias); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("tree", alias); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(removed); err != nil {
					t.Fatal(err)
				}
			case 1:
				fi, err := os.Lstat(alias)
				if err != nil {
					t.Fatal(err)
				}
				if entry.Name != "alias.txt" || entry.IsDir || entry.Size != fi.Size() ||
					!entry.LastWrite.Equal(fi.ModTime()) || !entry.LastAccess.Equal(fi.ModTime()) ||
					!entry.CreationTime.Equal(fi.ModTime()) {
					t.Fatalf("replacement link metadata: %+v", entry)
				}
			default:
				t.Fatalf("unexpected link: %q", entry.Name)
			}
			seen++
		}
		if seen != 2 {
			t.Fatalf("got %d links; want 2", seen)
		}
		if err := os.Remove(alias); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("regular.txt", alias); err != nil {
			t.Fatal(err)
		}
	}
	child := filepath.Join(root, "tree", "child.txt")
	if err := os.WriteFile(child, []byte{4}, 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alias-tree", "alias-tree/new/nested"} {
		if err := backend.Mkdir(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Stat(filepath.Join(root, "tree", "new", "nested")); err != nil || !fi.IsDir() {
		t.Fatalf("nested directory: %v, %v", fi, err)
	}
	for _, tc := range []struct {
		name, target string
		length       int64
		want         []byte
	}{
		{"alias.txt", "regular.txt", 2, []byte{1, 1, 2}},
		{"alias-tree/child.txt", "tree/child.txt", 1, []byte{4, 4}},
	} {
		if err := backend.CopyChunk(ctx, tc.name, 0, 1, tc.length); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(filepath.Join(root, tc.target)); err != nil || !bytes.Equal(data, tc.want) {
			t.Fatalf("copy through %q: %x, %v", tc.name, data, err)
		}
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
