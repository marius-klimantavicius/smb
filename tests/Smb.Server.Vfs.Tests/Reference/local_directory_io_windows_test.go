package vfs_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortWindowsLocalDirectoryIO(t *testing.T) {
	const errorInvalidFunction syscall.Errno = 1
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "parent", "directory")
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatal(err)
	}
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := backend.Open(ctx, vfs.OpenOptions{Path: "parent/./directory", Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}

	check := func(closed bool) {
		t.Helper()
		for _, op := range []struct {
			name   string
			call   func(context.Context, int64, []byte) (int, error)
			native syscall.Errno
		}{
			{"read", handle.Read, errorInvalidFunction},
			{"write", handle.Write, syscall.ERROR_ACCESS_DENIED},
		} {
			for _, offset := range []int64{-1, 0, 1, 1<<63 - 1} {
				for _, size := range []int{0, 2} {
					wantBuffer := bytes.Repeat([]byte{0xa5}, size)
					buffer := bytes.Clone(wantBuffer)
					count, err := op.call(ctx, offset, buffer)
					if count != 0 || !bytes.Equal(buffer, wantBuffer) {
						t.Errorf("%s closed=%t offset=%d size=%d: count=%d, buffer=%x", op.name, closed, offset, size, count, buffer)
					}
					if offset >= 0 && size == 0 {
						if err != nil {
							t.Errorf("%s closed=%t offset=%d size=%d: want success, got %v", op.name, closed, offset, size, err)
						}
						continue
					}
					wantOperation := op.name
					if offset < 0 {
						wantOperation += "at"
					}
					var pathError *os.PathError
					if !errors.As(err, &pathError) || pathError.Op != wantOperation || pathError.Path != path {
						t.Errorf("%s closed=%t offset=%d size=%d: want %s for %q, got %#v", op.name, closed, offset, size, wantOperation, path, err)
						continue
					}
					var errno syscall.Errno
					switch {
					case offset < 0:
						if pathError.Err.Error() != "negative offset" || errors.As(err, &errno) {
							t.Errorf("%s closed=%t size=%d: want negative offset, got %v", wantOperation, closed, size, err)
						}
					case closed:
						if !errors.Is(err, os.ErrClosed) || errors.As(err, &errno) {
							t.Errorf("%s offset=%d: want closed, got %v", op.name, offset, err)
						}
					default:
						if !errors.As(err, &errno) || errno != op.native {
							t.Errorf("%s offset=%d: want Win32 error %d, got %v", op.name, offset, op.native, err)
						}
					}
				}
			}
		}
	}

	check(false)
	if err := handle.Close(ctx); err != nil {
		t.Fatal(err)
	}
	check(true)
}
