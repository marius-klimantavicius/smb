package main

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestMemoryBackendPortOracle(t *testing.T) {
	ctx := context.Background()
	backend := newMemBackend()
	open := func(name string, disposition uint32, isDir bool) vfs.Handle {
		t.Helper()
		handle, err := backend.Open(ctx, vfs.OpenOptions{Path: name, Disposition: disposition, CreateDir: isDir})
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	write := func(h vfs.Handle, offset int64, data []byte) {
		t.Helper()
		if n, err := h.Write(ctx, offset, data); n != len(data) || err != nil {
			t.Fatalf("write %d bytes at %d: got %d, %v", len(data), offset, n, err)
		}
	}
	read := func(h vfs.Handle, offset int64, expected []byte) {
		t.Helper()
		actual := make([]byte, len(expected))
		if n, err := h.Read(ctx, offset, actual); n != len(expected) || err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("read %d: got %x, %d, %v, want %x", offset, actual, n, err, expected)
		}
	}
	list := func(h vfs.Handle, pattern string, expected []string) {
		t.Helper()
		var names []string
		for info, err := range h.Enumerate(ctx, pattern) {
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, info.Name)
		}
		if !reflect.DeepEqual(names, expected) {
			t.Fatalf("list %q: got %q, want %q", pattern, names, expected)
		}
	}

	root := open("", vfs.DispositionOpen, true)
	names := []string{"A", "a", "ab", "e\u0301", "é", "\ud7ff", "\ue000", "\ufffd", "\ufffe",
		"\U00010000", "\U00010001", "\U0010ffff"}
	for i := len(names) - 1; i >= 0; i-- {
		open(names[i], vfs.DispositionCreate, false)
	}
	list(root, "", names)
	list(root, "*", names)
	list(root, "?", []string{"A", "a"})
	list(root, "??", []string{"ab", "é"})
	list(root, "???", []string{"e\u0301", "\ud7ff", "\ue000", "\ufffd", "\ufffe"})
	list(root, "????", names[9:])
	list(root, "é", []string{"é"})
	list(root, "a*", []string{"a", "ab"})

	first := open("first", vfs.DispositionOpenIf, true)
	open("second", vfs.DispositionOpenIf, true)
	source := open("first/before", vfs.DispositionCreate, false)
	write(source, 0, []byte{7, 8})
	destination := []byte{99, 99}
	if n, err := source.Read(ctx, 1, destination); n != 1 || err != nil || !bytes.Equal(destination, []byte{8, 99}) {
		t.Fatalf("short read: got %d, %v, %v", n, err, destination)
	}
	for _, position := range []int64{2, 3} {
		if n, err := source.Read(ctx, position, destination); n != 0 || err != nil || !bytes.Equal(destination, []byte{8, 99}) {
			t.Fatalf("read at %d: got %d, %v, %v", position, n, err, destination)
		}
	}
	if n, err := source.Read(ctx, 0, nil); n != 0 || err != nil {
		t.Fatalf("zero-length read: got %d, %v", n, err)
	}
	const offset = (64 << 20) + (4 << 10) - 2
	write(source, offset, []byte{1, 2, 3, 4})
	read(source, offset-3, []byte{0, 0, 0, 1, 2, 3, 4})
	length := int64(offset + 1)
	if err := source.(*memHandle).SetInfo(ctx, &vfs.SetInfoRequest{EndOfFile: &length}); err != nil {
		t.Fatal(err)
	}
	write(source, offset+4, []byte{9})
	read(source, offset, []byte{1, 0, 0, 0, 9})

	open("second/after", vfs.DispositionCreate, false)
	if err := source.(*memHandle).Rename(ctx, "second/after", false); err != nil {
		t.Fatal(err)
	}
	alias := open("first/before", vfs.DispositionOpen, false)
	write(alias, 0, []byte{2})
	read(open("second/after", vfs.DispositionOpen, false), 0, []byte{2, 8})
	open("first/az", vfs.DispositionCreate, false)
	list(first, "before", []string{"after"})
	list(first, "*", []string{"az", "after"})
}

func TestMemoryBackendTimestampOracle(t *testing.T) {
	ctx := context.Background()
	backend := newMemBackend()
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "timestamps", Disposition: vfs.DispositionCreate})
	if err != nil {
		t.Fatal(err)
	}
	setter := handle.(vfs.SetInfoer)
	var expected uint64
	for _, ft := range []uint64{133486382451234567, 0, 94354848000000000, 116444735999999999, 1, ^uint64(0), 3805793549730810323} {
		request := &vfs.SetInfoRequest{}
		if ft != 0 {
			value := wire.FiletimeToTime(ft)
			request.LastWriteTime = &value
			expected = ft
		}
		if err := setter.SetInfo(ctx, request); err != nil {
			t.Fatal(err)
		}
		stat, err := handle.Stat(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stat.LastWrite != wire.FiletimeToTime(expected) || wire.TimeToFiletime(stat.LastWrite) != expected ||
			stat.CreationTime != stat.LastWrite || stat.LastAccess != stat.LastWrite || stat.ChangeTime != stat.LastWrite {
			t.Fatalf("FILETIME %d produced %#v", ft, stat)
		}
	}
	if n, err := handle.Write(ctx, 0, []byte{1}); n != 1 || err != nil {
		t.Fatalf("Write returned %d, %v", n, err)
	}
	written, err := handle.Stat(ctx)
	if err != nil || written.Size != 1 || written.LastWrite.Equal(wire.FiletimeToTime(expected)) {
		t.Fatalf("Stat after write returned %#v, %v", written, err)
	}
	overwritten, err := backend.Open(ctx, vfs.OpenOptions{Path: "timestamps", Disposition: vfs.DispositionOverwrite})
	if err != nil {
		t.Fatal(err)
	}
	want := written
	want.Size = 0
	if got, err := overwritten.Stat(ctx); err != nil || got != want {
		t.Fatalf("Stat after overwrite returned %#v, %v; want %#v", got, err, want)
	}
}
