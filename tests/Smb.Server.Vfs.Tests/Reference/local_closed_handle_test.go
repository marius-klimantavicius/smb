package vfs_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortLocalClosedHandle(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	checkError := func(operation string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s error = %v, want %v", operation, err, want)
		}
	}
	parent := filepath.Join(root, "parent")
	must(os.Mkdir(parent, 0755))
	source := filepath.Join(parent, "source")
	target := filepath.Join(parent, "target")
	must(os.WriteFile(target, []byte("other"), 0644))
	h, err := backend.Open(ctx, vfs.OpenOptions{Path: "parent/./source", Disposition: vfs.DispositionOverwriteIf})
	must(err)
	checkPathError := func(op string, err, reason error) *os.PathError {
		t.Helper()
		var pathError *os.PathError
		if !errors.As(err, &pathError) || pathError.Op != op || pathError.Path != source ||
			(reason != nil && !errors.Is(err, reason)) {
			t.Fatalf("%s error = %#v, want path %q and reason %v", op, err, source, reason)
		}
		return pathError
	}
	n, err := h.Write(ctx, 0, []byte("disk"))
	must(err)
	if n != 4 {
		t.Fatalf("write = %d, want 4", n)
	}
	buf := make([]byte, 2)
	if n, err = h.Read(ctx, 3, buf); n != 1 || buf[0] != 'k' || err != io.EOF {
		t.Fatalf("partial EOF = %d, %v, %v", n, buf[:n], err)
	}
	if n, err = h.Read(ctx, 4, buf); n != 0 || err != io.EOF {
		t.Fatalf("EOF = %d, %v", n, err)
	}
	must(h.Close(ctx))
	set := h.(vfs.SetInfoer)
	rename := h.(vfs.Renamer)
	checkData := func(path, want string) {
		t.Helper()
		data, err := os.ReadFile(path)
		must(err)
		if string(data) != want {
			t.Fatalf("%s content = %q, want %q", path, data, want)
		}
	}
	stat := func(path string) os.FileInfo {
		t.Helper()
		info, err := os.Stat(path)
		must(err)
		return info
	}
	checkData(source, "disk")
	statOp, closedStat := "stat", os.ErrClosed
	if runtime.GOOS == "windows" {
		statOp = "GetFileType"
		closedStat = syscall.Errno(6) // ERROR_INVALID_HANDLE from GetFileType
	}
	_, err = h.Stat(ctx)
	checkPathError(statOp, err, closedStat)
	_, err = h.Read(ctx, 0, make([]byte, 1))
	checkPathError("read", err, os.ErrClosed)
	_, err = h.Read(ctx, 4, buf)
	checkPathError("read", err, os.ErrClosed)
	_, err = h.Write(ctx, 0, []byte("x"))
	checkPathError("write", err, os.ErrClosed)
	checkPathError("close", h.Close(ctx), os.ErrClosed)
	for _, operation := range []struct {
		op string
		io func(context.Context, int64, []byte) (int, error)
	}{{"readat", h.Read}, {"writeat", h.Write}} {
		if n, err := operation.io(ctx, 1<<63-1, nil); n != 0 || err != nil {
			t.Fatalf("empty I/O = %d, %v", n, err)
		}
		for _, bytes := range [][]byte{nil, buf} {
			n, err := operation.io(ctx, -1, bytes)
			if reason := checkPathError(operation.op, err, nil).Err; n != 0 || reason.Error() != "negative offset" {
				t.Fatalf("negative offset = %d, %v", n, err)
			}
		}
	}
	appendHandle, err := backend.Open(ctx, vfs.OpenOptions{Path: "parent/source", Disposition: vfs.DispositionOpen, Append: true})
	must(err)
	if _, appendErr := appendHandle.Write(ctx, 0, nil); appendErr == nil {
		t.Fatal("positional append write succeeded")
	} else {
		must(appendHandle.Close(ctx))
		for _, offset := range []int64{-1, 0} {
			_, err := appendHandle.Write(ctx, offset, nil)
			checkError("closed positional append write", err, appendErr)
		}
	}
	if n, err := appendHandle.Read(ctx, 0, nil); n != 0 || err != nil {
		t.Fatalf("closed append handle empty read = %d, %v", n, err)
	}

	stamp := time.Unix(1704164645, 123456700)
	access, write := stamp.Add(-time.Hour), stamp.Add(time.Hour)
	must(os.Chtimes(source, stamp, stamp))
	initialMode := stat(source).Mode()
	ignored, readonly := uint32(0x01), uint32(0x02)
	length := int64(-1)
	must(set.SetInfo(ctx, &vfs.SetInfoRequest{}))
	must(set.SetInfo(ctx, &vfs.SetInfoRequest{ChangeTime: &write, Attributes: &ignored}))
	checkPathError("truncate", set.SetInfo(ctx, &vfs.SetInfoRequest{
		EndOfFile: &length, LastWriteTime: &write, Attributes: &readonly,
	}), os.ErrClosed)
	if info := stat(source); info.Size() != 4 || !info.ModTime().Equal(stamp) || info.Mode() != initialMode {
		t.Fatalf("no-op or rejected update changed disk metadata: %+v", info)
	}
	for _, request := range []*vfs.SetInfoRequest{{LastAccessTime: &access}, {CreationTime: &stamp}} {
		before := time.Now().Add(-time.Second)
		must(set.SetInfo(ctx, request))
		if current := stat(source).ModTime(); current.Before(before) || current.After(time.Now().Add(time.Second)) {
			t.Fatalf("omitted mtime = %s, want current time", current)
		}
		must(os.Chtimes(source, stamp, stamp))
	}
	must(set.SetInfo(ctx, &vfs.SetInfoRequest{LastAccessTime: &access, LastWriteTime: &write, Attributes: &readonly}))
	if info := stat(source); !info.ModTime().Equal(write) || info.Mode().Perm()&0200 != 0 {
		t.Fatalf("explicit times or read-only mode did not reach disk: %+v", info)
	}
	must(os.Chmod(source, initialMode))

	checkError("collision", rename.Rename(ctx, "ignored/target", false), os.ErrExist)
	checkData(target, "other")
	must(rename.Rename(ctx, "ignored/target", true))
	checkData(target, "disk")
	_, err = os.Stat(source)
	checkError("old name after rename", err, os.ErrNotExist)
	checkError("collision before missing source", rename.Rename(ctx, "target", false), os.ErrExist)
	checkError("same name with missing source", rename.Rename(ctx, "source", true), os.ErrNotExist)
	checkPathError("chtimes", set.SetInfo(ctx, &vfs.SetInfoRequest{LastWriteTime: &stamp}), os.ErrNotExist)
	_, err = h.Stat(ctx)
	checkPathError(statOp, err, closedStat)
	checkPathError("truncate", set.SetInfo(ctx, &vfs.SetInfoRequest{
		EndOfFile: &length, LastWriteTime: &stamp,
	}), os.ErrClosed)
	must(set.SetInfo(ctx, &vfs.SetInfoRequest{}))
	checkData(target, "disk")

	must(os.Mkdir(source, 0755))
	marker := filepath.Join(source, "marker")
	must(os.WriteFile(marker, []byte("fresh"), 0644))
	must(set.SetInfo(ctx, &vfs.SetInfoRequest{LastWriteTime: &stamp}))
	if !stat(source).ModTime().Equal(stamp) || !stat(target).ModTime().Equal(write) {
		t.Fatal("metadata update did not use the replacement at the original path")
	}
	_, err = h.Stat(ctx)
	checkPathError(statOp, err, closedStat)
	must(rename.Rename(ctx, "ignored/moved", false))
	checkData(filepath.Join(parent, "moved", "marker"), "fresh")
	t.Log("closed stat and truncation fail on the descriptor; rename and basic metadata use the original path")
}
