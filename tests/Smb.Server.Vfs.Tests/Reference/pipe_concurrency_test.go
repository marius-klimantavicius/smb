package vfs_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
)

// Copy this file into smb/vfs in the Go checkout at d07dc723.
// Run go test -race -run '^TestPort(ConcurrentPipeReads|PipeReadAcrossClose)$' ./smb/vfs with Go 1.26.0.
func TestPortConcurrentPipeReads(t *testing.T) {
	ctx := context.Background()
	entered, resume := make(chan struct{}), make(chan struct{})
	finishFirst := sync.OnceFunc(func() { close(resume) })
	defer finishFirst()
	var calls atomic.Int32
	backend := vfs.NewPipeBackend()
	backend.Register("echo", func(input []byte) []byte {
		calls.Add(1)
		if input[0] == 1 {
			close(entered)
			<-resume
		}
		return input
	})
	pipe, err := backend.Open(ctx, vfs.OpenOptions{Path: "echo", Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close(ctx)

	write := func(input []byte) {
		t.Helper()
		if n, err := pipe.Write(ctx, 0, input); n != len(input) || err != nil {
			t.Fatalf("write returned %d, %v, want %d bytes", n, err, len(input))
		}
	}
	read := func(output, want []byte) {
		t.Helper()
		n, err := pipe.Read(ctx, 0, output)
		if err != nil || n != len(want) || !bytes.Equal(output[:n], want) {
			t.Fatalf("read returned %d, %v into %v, want %v", n, err, output, want)
		}
	}
	checkCalls := func(want int32) {
		t.Helper()
		if got := calls.Load(); got != want {
			t.Fatalf("handler called %d times, want %d", got, want)
		}
	}

	first := []byte{1, 2, 3}
	write(first)
	copy(first, []byte{99, 99, 99})
	type readResult struct {
		n   int
		err error
	}
	done := make(chan readResult, 1)
	firstOutput := make([]byte, 1)
	go func() {
		n, err := pipe.Read(ctx, 0, firstOutput)
		done <- readResult{n, err}
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first handler did not start")
	}

	output := make([]byte, 1)
	read(output, nil)
	checkCalls(1)
	write([]byte{40, 41, 42})
	second := []byte{4, 5, 6}
	write(second)
	copy(second, []byte{99, 99, 99})
	read(output, []byte{4})
	write([]byte{7, 8})
	read(nil, nil)
	read(output, []byte{5})
	checkCalls(2)

	finishFirst()
	select {
	case result := <-done:
		if result.err != nil || result.n != 1 || firstOutput[0] != 1 {
			t.Fatalf("first read returned %d, %v into %v", result.n, result.err, firstOutput)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first read did not finish")
	}
	remaining := make([]byte, 4)
	read(remaining, []byte{2, 3})
	read(nil, nil)
	checkCalls(3)
	read(remaining, []byte{7, 8})
	read(remaining, nil)
}

func TestPortPipeReadAcrossClose(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		want []byte
	}{
		{"one-byte buffer", []byte{1}},
		{"zero-byte buffer", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered, resume := make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(resume) })
			defer finish()
			var calls atomic.Int32
			backend := vfs.NewPipeBackend()
			backend.Register("echo", func(input []byte) []byte {
				if calls.Add(1) == 1 {
					close(entered)
					<-resume
				}
				return input
			})
			pipe, err := backend.Open(ctx, vfs.OpenOptions{Path: "echo", Disposition: vfs.DispositionOpen})
			if err != nil {
				t.Fatal(err)
			}
			if n, err := pipe.Write(ctx, 0, []byte{1, 9}); n != 2 || err != nil {
				t.Fatalf("first write returned %d, %v", n, err)
			}
			type readResult struct {
				n   int
				err error
			}
			output := bytes.Repeat([]byte{99}, len(tc.want))
			read := make(chan readResult, 1)
			go func() {
				n, err := pipe.Read(ctx, 0, output)
				read <- readResult{n, err}
			}()
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("handler did not start")
			}
			closed := make(chan error, 1)
			go func() {
				if n, err := pipe.Write(ctx, 0, []byte{10}); n != 1 || err != nil {
					closed <- fmt.Errorf("pending write returned %d, %v", n, err)
					return
				}
				closed <- pipe.Close(ctx)
			}()
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("close did not finish while the handler was paused")
			}

			checkClosedReads := func() {
				t.Helper()
				buffer := []byte{99}
				if n, err := pipe.Read(ctx, 0, buffer); n != 0 || err != io.EOF || buffer[0] != 99 {
					t.Fatalf("read after close returned %d, %v into %v", n, err, buffer)
				}
				if n, err := pipe.Read(ctx, 0, nil); n != 0 || err != io.EOF {
					t.Fatalf("zero-byte read after close returned %d, %v", n, err)
				}
			}
			checkClosedReads()
			finish()
			select {
			case result := <-read:
				if result.n != len(tc.want) || result.err != nil || !bytes.Equal(output, tc.want) {
					t.Fatalf("active read returned %d, %v into %v, want %v", result.n, result.err, output, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("active read did not finish")
			}
			checkClosedReads()
			if got := calls.Load(); got != 1 {
				t.Fatalf("handler called %d times, want 1", got)
			}
		})
	}
}
