package vfs_test

import (
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func boundaryDiskTimes(t *testing.T, path string) (time.Time, time.Time) {
	t.Helper()
	nativePath, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var stat syscall.Win32FileAttributeData
	if err := syscall.GetFileAttributesEx(nativePath, 0, (*byte)(unsafe.Pointer(&stat))); err != nil {
		t.Fatal(err)
	}
	return time.Unix(0, stat.LastAccessTime.Nanoseconds()), time.Unix(0, stat.LastWriteTime.Nanoseconds())
}
