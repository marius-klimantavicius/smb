package vfs_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortWindowsLocalMetadata(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	open := func(t *testing.T, options vfs.OpenOptions) vfs.Handle {
		t.Helper()
		handle, err := backend.Open(ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	parent := open(t, vfs.OpenOptions{Disposition: vfs.DispositionOpen})
	defer parent.Close(ctx)

	for _, name := range []string{"file", "directory"} {
		t.Run(name, func(t *testing.T) {
			directory := name == "directory"
			path := filepath.Join(root, name)
			disposition := vfs.DispositionOpen
			var size int64
			if !directory {
				disposition = vfs.DispositionOverwriteIf
				size = 4
			}
			options := vfs.OpenOptions{Path: name, Disposition: disposition, CreateDir: directory}
			entry := open(t, options)
			if !directory {
				n, err := entry.Write(ctx, 0, []byte{1, 2, 3, 4, 5})
				entry.Close(ctx)
				if err != nil || n != 5 {
					t.Fatalf("write = %d, %v", n, err)
				}
				options.Disposition = vfs.DispositionOpen
				entry = open(t, options)
			}
			defer entry.Close(ctx)

			nativePath, err := syscall.UTF16PtrFromString(path)
			if err != nil {
				t.Fatal(err)
			}
			diskInfo := func() syscall.Win32FileAttributeData {
				t.Helper()
				var data syscall.Win32FileAttributeData
				if err := syscall.GetFileAttributesEx(nativePath, 0, (*byte)(unsafe.Pointer(&data))); err != nil {
					t.Fatal(err)
				}
				return data
			}
			original := diskInfo()
			defer syscall.SetFileAttributes(nativePath, original.FileAttributes)
			attributes := original.FileAttributes | syscall.FILE_ATTRIBUTE_SYSTEM
			if err := syscall.SetFileAttributes(nativePath, attributes); err != nil {
				t.Fatal(err)
			}
			initial := time.Unix(1704164645, 123456700)
			access := initial.Add(-time.Hour + 100*time.Nanosecond)
			if err := os.Chtimes(path, access, initial); err != nil {
				t.Fatal(err)
			}
			set := func(req vfs.SetInfoRequest) {
				t.Helper()
				if err := entry.(vfs.SetInfoer).SetInfo(ctx, &req); err != nil {
					t.Fatal(err)
				}
			}
			verify := func(step string, write, access time.Time, attributes uint32) {
				t.Helper()
				before := time.Now()
				stat, err := entry.Stat(ctx)
				if err != nil {
					t.Fatal(err)
				}
				results := []vfs.FileInfo{stat}
				for listing, err := range parent.Enumerate(ctx, name) {
					if err != nil {
						t.Fatal(err)
					}
					results = append(results, listing)
				}
				after := time.Now()
				if len(results) != 2 {
					t.Fatalf("%s: expected one listing result, got %d", step, len(results)-1)
				}
				for _, info := range results {
					if info.Name != name || info.Size != size || info.IsDir != directory || info.Attributes != 0 ||
						!info.CreationTime.Equal(write) || !info.LastAccess.Equal(write) || !info.LastWrite.Equal(write) ||
						info.ChangeTime.Before(before) || info.ChangeTime.After(after) {
						t.Fatalf("%s: unexpected VFS metadata: %+v", step, info)
					}
				}
				disk := diskInfo()
				if disk.CreationTime != original.CreationTime || disk.LastAccessTime.Nanoseconds() != access.UnixNano() ||
					disk.LastWriteTime.Nanoseconds() != write.UnixNano() || disk.FileAttributes != attributes {
					t.Fatalf("%s: unexpected filesystem metadata: %+v", step, disk)
				}
			}
			if !directory {
				set(vfs.SetInfoRequest{EndOfFile: &size, LastAccessTime: &access, LastWriteTime: &initial})
			}
			verify("initial", initial, access, attributes)

			updatedAccess := access.Add(100 * time.Nanosecond)
			set(vfs.SetInfoRequest{LastAccessTime: &updatedAccess})
			verify("access-only", initial, updatedAccess, attributes)

			set(vfs.SetInfoRequest{CreationTime: &access})
			verify("creation-only", initial, initial, attributes)

			explicitWrite := time.Unix(-1, 123456789)
			set(vfs.SetInfoRequest{LastWriteTime: &explicitWrite})
			verify("write-only", time.Unix(-1, 123456800), initial, attributes)

			set(vfs.SetInfoRequest{LastAccessTime: &access, LastWriteTime: &initial, CreationTime: &access})
			verify("explicit", initial, access, attributes)

			unhandled, readOnly, zero := uint32(1), uint32(2), uint32(0)
			set(vfs.SetInfoRequest{ChangeTime: &access, Attributes: &unhandled})
			set(vfs.SetInfoRequest{})
			verify("omitted", initial, access, attributes)

			set(vfs.SetInfoRequest{Attributes: &readOnly})
			set(vfs.SetInfoRequest{Attributes: &zero})
			verify("read-only", initial, access, attributes|syscall.FILE_ATTRIBUTE_READONLY)
		})
	}
}
