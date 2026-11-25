package main

import (
	"bytes"
	"context"
	"iter"
	"slices"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestMemoryBackendEnumerationOracle(t *testing.T) {
	ctx := context.Background()
	backend := newMemBackend()
	open := func(name string, disposition uint32) vfs.Handle {
		t.Helper()
		handle, err := backend.Open(ctx, vfs.OpenOptions{Path: name, Disposition: disposition})
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	entries := open("", vfs.DispositionOpen).Enumerate(ctx, "*")
	open("a", vfs.DispositionCreate)
	file := open("b", vfs.DispositionCreate)
	tail := open("c", vfs.DispositionCreate)
	if n, err := file.Write(ctx, 0, []byte{1}); n != 1 || err != nil {
		t.Fatalf("initial write: %d, %v", n, err)
	}
	type entry struct {
		name string
		size int64
	}
	checkEntries := func(want ...entry) {
		t.Helper()
		var got []entry
		for info, err := range entries {
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, entry{info.Name, info.Size})
		}
		if !slices.Equal(got, want) {
			t.Fatalf("entries = %v, want %v", got, want)
		}
	}
	checkEntries(entry{"a", 0}, entry{"b", 1}, entry{"c", 0})

	if err := backend.Remove(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := tail.(vfs.Renamer).Rename(ctx, "d", false); err != nil {
		t.Fatal(err)
	}
	open("aa", vfs.DispositionCreate)

	next, stop := iter.Pull2(entries)
	defer stop()
	info, err, ok := next()
	if !ok || err != nil || info.Name != "aa" {
		t.Fatalf("fresh iteration starts with %q, %v, %t", info.Name, err, ok)
	}
	if backend.mu.TryLock() {
		backend.mu.Unlock()
		t.Fatal("Go iterator unlocked while suspended")
	}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := file.Write(ctx, 1, []byte{2})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not start")
	}
	select {
	case err := <-done:
		t.Fatalf("writer completed during the suspended Go iteration: %v", err)
	default:
	}
	info, err, ok = next()
	if !ok || err != nil || info.Name != "b" || info.Size != 1 {
		t.Fatalf("suspended iteration resumed with %#v, %v, %t", info, err, ok)
	}
	stop() // Release the mutex before consuming d.
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not complete after stopping the iterator")
	}
	data := make([]byte, 2)
	if n, err := file.Read(ctx, 0, data); n != len(data) || err != nil || !bytes.Equal(data, []byte{1, 2}) {
		t.Fatalf("read after write: %v, %d, %v", data, n, err)
	}
	checkEntries(entry{"aa", 0}, entry{"b", 2}, entry{"d", 0})
}
