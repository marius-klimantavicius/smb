package vfs_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortLinuxDirectoryNameBytes(t *testing.T) {
	root := t.TempDir()
	names := []string{"\xe2\x82A", "水🌲", "��A", "\xff"}
	modified := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	for i, name := range names {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, bytes.Repeat([]byte{'a'}, i+1), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
	}
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dir, err := backend.Open(ctx, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close(ctx)
	for _, tc := range []struct {
		pattern string
		indices []int
	}{{"*", []int{0, 1, 2, 3}}, {"??A", []int{0, 2}}, {"��A", []int{2}}, {"?", []int{3}}, {"\xe2\x82A", []int{0}}, {"*\x82A", []int{0}}, {"\xff", []int{3}}, {"[�]", []int{3}}} {
		var got []int
		for entry, err := range dir.Enumerate(ctx, tc.pattern) {
			if err != nil {
				t.Fatal(err)
			}
			index := slices.Index(names, entry.Name)
			if index < 0 || entry.Size != int64(index+1) || entry.IsDir || !entry.LastWrite.Equal(modified) {
				t.Fatalf("pattern %q: unexpected name or metadata for %x", tc.pattern, entry.Name)
			}
			got = append(got, index)
		}
		if !slices.Equal(got, tc.indices) {
			t.Fatalf("pattern %q: got %v, want %v", tc.pattern, got, tc.indices)
		}
	}
	for _, pattern := range []string{"[\xff]", "\xff["} {
		want := fmt.Sprintf("vfs: bad search pattern %q: %v", pattern, filepath.ErrBadPattern)
		var got error
		for _, got = range dir.Enumerate(ctx, pattern) {
			break
		}
		if got == nil || got.Error() != want {
			t.Fatalf("pattern %q: got %v, want %s", pattern, got, want)
		}
	}
	if err := os.Remove(filepath.Join(root, "��A")); err != nil {
		t.Fatal(err)
	}
	var remaining []string
	for entry, err := range dir.Enumerate(ctx, "*") {
		if err != nil {
			t.Fatal(err)
		}
		remaining = append(remaining, entry.Name)
	}
	if !slices.Equal(remaining, []string{names[0], names[1], names[3]}) {
		t.Fatalf("listing after removal: %x", remaining)
	}
	if err := os.Symlink("水🌲", filepath.Join(root, "\xffL")); err != nil {
		t.Fatal(err)
	}
	var links []string
	for entry, err := range dir.Enumerate(ctx, "?L") {
		if err != nil || entry.IsDir || entry.Size != int64(len("水🌲")) {
			t.Fatalf("link metadata: %+v, %v", entry, err)
		}
		links = append(links, entry.Name)
	}
	if !slices.Equal(links, []string{"\xffL"}) {
		t.Fatalf("link names: %x", links)
	}
}
