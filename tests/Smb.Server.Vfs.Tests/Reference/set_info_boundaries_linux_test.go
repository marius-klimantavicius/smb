package vfs_test

import (
	"syscall"
	"testing"
	"time"
)

func boundaryDiskTimes(t *testing.T, path string) (time.Time, time.Time) {
	t.Helper()
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		t.Fatal(err)
	}
	accessSec, accessNsec := stat.Atim.Unix()
	writeSec, writeNsec := stat.Mtim.Unix()
	return time.Unix(accessSec, accessNsec), time.Unix(writeSec, writeNsec)
}
