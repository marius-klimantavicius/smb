//go:build linux || windows

package vfs_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

func TestPortLocalSetInfoBoundaries(t *testing.T) {
	if runtime.GOOS == "linux" && strconv.IntSize != 64 {
		t.Skip("requires 64-bit Linux timestamp support")
	}
	vectors, err := os.ReadFile("set-info-boundaries.txt")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(root, "probe")
	if err := os.WriteFile(probe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	seedAccess := time.Unix(1704161045, 123456700)
	seedWrite := time.Unix(1704164645, 123456700)

	for _, name := range []string{"file", "directory"} {
		t.Run(name, func(t *testing.T) {
			directory := name == "directory"
			path := filepath.Join(root, name)
			if !directory {
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			handle, err := backend.Open(ctx, vfs.OpenOptions{Path: name, Disposition: vfs.DispositionOpen, CreateDir: directory})
			if err != nil {
				t.Fatal(err)
			}
			defer handle.Close(ctx)
			check := func(step string, req vfs.SetInfoRequest, access, write time.Time) {
				t.Helper()
				if err := os.Chtimes(path, seedAccess, seedWrite); err != nil {
					t.Fatal(err)
				}
				if err := handle.(vfs.SetInfoer).SetInfo(ctx, &req); err != nil {
					t.Fatalf("%s: %v", step, err)
				}
				stat, err := handle.Stat(ctx)
				if err != nil {
					t.Fatal(err)
				}
				diskAccess, diskWrite := boundaryDiskTimes(t, path)
				if !stat.LastWrite.Equal(write) || !diskAccess.Equal(access) || !diskWrite.Equal(write) {
					t.Fatalf("%s: want access %s and write %s, got disk access %s, disk write %s, and handle write %s",
						step, access, write, diskAccess, diskWrite, stat.LastWrite)
				}
			}
			for _, line := range strings.Split(strings.TrimSpace(string(vectors)), "\n") {
				fields := strings.Fields(line)
				input := parseBoundaryTime(t, fields[1:3])
				result := fields[3:5]
				if runtime.GOOS == "windows" {
					result = fields[5:7]
				}
				access, write := seedAccess, seedWrite
				if result[0] != "omit" {
					expected := parseBoundaryTime(t, result)
					// Let the filesystem apply its own range limits to the expected times.
					if err := os.Chtimes(probe, expected, expected); err != nil {
						t.Fatal(err)
					}
					access, write = boundaryDiskTimes(t, probe)
				}
				check(fields[0]+" access", vfs.SetInfoRequest{LastAccessTime: &input}, access, seedWrite)
				check(fields[0]+" write", vfs.SetInfoRequest{LastWriteTime: &input}, seedWrite, write)
			}
			zero := time.Time{}
			check("both Go zero", vfs.SetInfoRequest{LastAccessTime: &zero, LastWriteTime: &zero}, seedAccess, seedWrite)
			check("both omitted", vfs.SetInfoRequest{}, seedAccess, seedWrite)
		})
	}
}

func parseBoundaryTime(t *testing.T, fields []string) time.Time {
	t.Helper()
	sec, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	nsec, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return time.Unix(sec, nsec)
}
