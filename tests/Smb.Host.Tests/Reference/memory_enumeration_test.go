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
	root := open("", vfs.DispositionOpen)
	entries := root.Enumerate(ctx, "*")
	emptyPatternEntries := root.Enumerate(ctx, "")
	open("\ue000", vfs.DispositionCreate)
	file := open("\U00010000", vfs.DispositionCreate)
	tail := open("\U00010001", vfs.DispositionCreate)
	if n, err := file.Write(ctx, 0, []byte{1}); n != 1 || err != nil {
		t.Fatalf("initial write: %d, %v", n, err)
	}
	type entry struct {
		name string
		size int64
	}
	checkEntries := func(want ...entry) {
		t.Helper()
		for _, sequence := range []iter.Seq2[vfs.FileInfo, error]{entries, emptyPatternEntries} {
			var got []entry
			for info, err := range sequence {
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, entry{info.Name, info.Size})
			}
			if !slices.Equal(got, want) {
				t.Fatalf("entries = %v, want %v", got, want)
			}
		}
	}
	checkEntries(entry{"\ue000", 0}, entry{"\U00010000", 1}, entry{"\U00010001", 0})

	if err := backend.Remove(ctx, "\ue000"); err != nil {
		t.Fatal(err)
	}
	if err := tail.(vfs.Renamer).Rename(ctx, "\U00010002", false); err != nil {
		t.Fatal(err)
	}
	open("\ufffd", vfs.DispositionCreate)

	next, stop := iter.Pull2(entries)
	defer stop()
	info, err, ok := next()
	if !ok || err != nil || info.Name != "\ufffd" {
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
	if !ok || err != nil || info.Name != "\U00010000" || info.Size != 1 {
		t.Fatalf("suspended iteration resumed with %#v, %v, %t", info, err, ok)
	}
	stop() // Release the mutex before consuming the last entry.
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
	checkEntries(entry{"\ufffd", 0}, entry{"\U00010000", 2}, entry{"\U00010002", 0})
}
