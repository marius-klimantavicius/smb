package vfs

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Copy this file into smb/vfs in the Go checkout at d07dc723.
// Run go test -race -run '^TestPortConcurrentPipeReads$' ./smb/vfs with Go 1.26.0.
func TestPortConcurrentPipeReads(t *testing.T) {
	ctx := context.Background()
	entered, resume := make(chan struct{}), make(chan struct{})
	finishFirst := sync.OnceFunc(func() { close(resume) })
	defer finishFirst()
	var calls atomic.Int32
	backend := NewPipeBackend()
	backend.Register("echo", func(input []byte) []byte {
		calls.Add(1)
		if input[0] == 1 {
			close(entered)
			<-resume
		}
		return input
	})
	pipe, err := backend.Open(ctx, OpenOptions{Path: "echo"})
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

	// A close that completes inside the callback leaves the active read's return value intact.
	var closing Handle
	backend.Register("closing", func(input []byte) []byte {
		if err := closing.Close(ctx); err != nil {
			t.Fatal(err)
		}
		return input
	})
	closing, err = backend.Open(ctx, OpenOptions{Path: "closing"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := closing.Write(ctx, 0, []byte{1, 9}); err != nil {
		t.Fatal(err)
	}
	if n, err := closing.Read(ctx, 0, output); n != 1 || err != nil || output[0] != 1 {
		t.Fatalf("active read across close returned %d, %v into %v", n, err, output)
	}
	if n, err := closing.Read(ctx, 0, remaining); n != 0 || err != io.EOF {
		t.Fatalf("next read after close returned %d, %v", n, err)
	}
}
