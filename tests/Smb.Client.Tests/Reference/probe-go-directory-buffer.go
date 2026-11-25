// Build from the pinned client module with go build -o PROBE /absolute/path/to/this/file.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"time"

	"github.com/hirochachacha/go-smb2"
)

type readNames func(int) ([]string, error)
type openDirectory func(*smb2.Share, string) (readNames, func() error)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: probe-go-directory-buffer ADDRESS")
		os.Exit(2)
	}
	conn := must(net.DialTimeout("tcp", os.Args[1], 5*time.Second))
	defer conn.Close()
	dialer := smb2.Dialer{Initiator: &smb2.NTLMInitiator{
		User: "dirprobe", Password: "loopback-password", Domain: "WORKGROUP",
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	session := must(dialer.DialContext(ctx, conn))
	defer session.Logoff()
	share := must(session.WithContext(ctx).Mount("share"))
	defer share.Umount()

	for _, implementation := range []struct {
		name string
		open openDirectory
	}{
		{"Readdir", func(s *smb2.Share, path string) (readNames, func() error) {
			f := must(s.Open(path))
			return func(n int) ([]string, error) {
				entries, err := f.Readdir(n)
				if err != nil {
					return nil, err
				}
				names := make([]string, len(entries))
				for i, entry := range entries {
					names[i] = entry.Name()
				}
				return names, nil
			}, f.Close
		}},
		{"Readdirnames", func(s *smb2.Share, path string) (readNames, func() error) {
			f := must(s.Open(path))
			return f.Readdirnames, f.Close
		}},
		{"DirFS.Open.ReadDir", func(s *smb2.Share, path string) (readNames, func() error) {
			f := must(s.DirFS(path).Open(".")).(fs.ReadDirFile)
			return func(n int) ([]string, error) {
				entries, err := f.ReadDir(n)
				if err != nil {
					return nil, err
				}
				names := make([]string, len(entries))
				for i, entry := range entries {
					names[i] = entry.Name()
				}
				return names, nil
			}, f.Close
		}},
	} {
		for _, canceled := range []bool{false, true} {
			fmt.Printf("%s canceled=%t\n", implementation.name, canceled)
			probeDirectoryBuffer(ctx, share, implementation.open, canceled)
		}
	}
}

func probeDirectoryBuffer(ctx context.Context, share *smb2.Share, open openDirectory, canceled bool) {
	invalidate := func(path string) (readNames, func()) {
		if !canceled {
			read, close := open(share.WithContext(ctx), path)
			return read, func() {
				if err := close(); err != nil {
					panic(err)
				}
			}
		}
		ctx, cancel := context.WithCancel(ctx)
		read, _ := open(share.WithContext(ctx), path)
		return read, cancel
	}

	read, done := invalidate("entries")
	first := must(read(1))
	if len(first) != 1 {
		panic(fmt.Sprintf("first read = %v", first))
	}
	done()
	second := must(read(1))
	if len(second) != 1 {
		panic(fmt.Sprintf("cached read = %v", second))
	}
	for _, count := range []int{3, 0} {
		names, err := read(count)
		var path *os.PathError
		if names != nil || !errors.As(err, &path) || path.Op != "readdir" || path.Path != "entries" {
			panic(fmt.Sprintf("read(%d) = %v, %v", count, names, err))
		}
		if canceled {
			var cause *smb2.ContextError
			if !errors.As(path.Err, &cause) || !errors.Is(cause.Err, context.Canceled) {
				panic(err)
			}
		} else {
			var cause *smb2.ResponseError
			if !errors.As(path.Err, &cause) || cause.Code != 0xC0000008 { // STATUS_INVALID_HANDLE
				panic(err)
			}
		}
		fmt.Printf("  read(%d): %v (%T)\n", count, err, path.Err)
	}
	retained := must(read(2))
	all := append(append(first, second...), retained...)
	slices.Sort(all)
	if !slices.Equal(all, []string{"a.txt", "b.txt", "c.txt", "d.txt"}) {
		panic(fmt.Sprintf("combined entries = %v", all))
	}
	fmt.Printf("  retained=%v\n", retained)

	for _, path := range []string{"entries", "empty"} {
		read, done := invalidate(path)
		want := 0
		if path == "entries" {
			want = 4
		}
		if all := must(read(0)); len(all) != want {
			panic(fmt.Sprintf("%s all entries = %v", path, all))
		}
		done()
		if names, err := read(1); len(names) != 0 || err != io.EOF {
			panic(fmt.Sprintf("%s known EOF = %v, %v", path, names, err))
		}
		if names := must(read(-1)); len(names) != 0 {
			panic(fmt.Sprintf("%s known empty all-entries = %v", path, names))
		}
		fmt.Printf("  %s: read(1)=EOF, read(-1)=empty success\n", path)
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
