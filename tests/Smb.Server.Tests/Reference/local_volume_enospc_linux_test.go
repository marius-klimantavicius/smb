package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

const enospcBlock = 4096

func enospcVolume(t *testing.T) (string, []byte) {
	t.Helper()
	root := os.Getenv("SMB_ENOSPC_ROOT")
	if root == "" {
		t.Fatal("run this fixture with compare-local-volume-enospc.sh")
	}
	expected := bytes.Repeat([]byte{0x53}, 3*enospcBlock)
	copy(expected[enospcBlock:], bytes.Repeat([]byte{0x61}, enospcBlock))
	copy(expected[2*enospcBlock:], bytes.Repeat([]byte{0x62}, enospcBlock))
	return root, expected
}

func checkLocalWriteBytes(t *testing.T, root string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(root, "data"))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("disk: got %d bytes, want %d exact bytes, read error %v", len(got), len(want), err)
	}
}

func TestPortLocalVolumeEnospcDirect(t *testing.T) {
	root, expected := enospcVolume(t)
	ctx := context.Background()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	h, err := backend.Open(ctx, vfs.OpenOptions{Path: "data", Disposition: vfs.DispositionOpen})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	checkStored := func(length int) {
		t.Helper()
		info, err := h.Stat(ctx)
		if err != nil || info.Size != int64(length) {
			t.Fatalf("Stat size=%d, want %d; error=%v", info.Size, length, err)
		}
		checkLocalWriteBytes(t, root, expected[:length])
	}
	if n, err := h.Write(ctx, 0, expected[:enospcBlock]); n != enospcBlock || err != nil {
		t.Fatalf("seed: count=%d error=%v", n, err)
	}
	checkStored(enospcBlock)
	checkFull := func(phase string, offset int) {
		t.Helper()
		n, err := h.Write(ctx, int64(offset), expected[offset:])
		checkStored(2 * enospcBlock)
		var pathErr *os.PathError
		if !errors.Is(err, syscall.ENOSPC) || !errors.As(err, &pathErr) || pathErr.Op != "write" ||
			pathErr.Path != filepath.Join(root, "data") || n != 0 {
			t.Fatalf("%s: count=%d, want 0 and write PathError wrapping ENOSPC, got %T %v", phase, n, err, err)
		}
		t.Logf("%s: %T, errno=%d, count=%d, stored=%d, exact bytes verified", phase, err, syscall.ENOSPC, n, 2*enospcBlock)
	}
	// Go 1.26.0's os.File.WriteAt checks the pwrite error before adding its count.
	checkFull("partial", enospcBlock)
	checkFull("zero progress", 2*enospcBlock)
	const end = 2 * enospcBlock
	if err := backend.CopyChunk(ctx, "data", end-1, end, 2); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("copy with one source byte before EOF: want ENOSPC, got %v", err)
	}
	checkStored(end)
	if err := backend.CopyChunk(ctx, "data", end, end, 2); err != io.EOF {
		t.Fatalf("copy starting at EOF: want EOF, got %v", err)
	}
	checkStored(end)
	t.Log("full-volume copy: one source byte returned ENOSPC; zero source bytes returned EOF")
	if err := backend.Remove(ctx, "filler"); err != nil {
		t.Fatal(err)
	}
	n, err := h.Write(ctx, 2*enospcBlock, expected[2*enospcBlock:])
	if n != enospcBlock || err != nil {
		t.Fatalf("retry: count=%d error=%v", n, err)
	}
	checkStored(3 * enospcBlock)
	t.Logf("retry: count=%d, stored=%d, exact bytes verified", n, 3*enospcBlock)
}

func TestPortLocalVolumeEnospcWire(t *testing.T) {
	root, expected := enospcVolume(t)
	write, read := localWriteFixture(t, root)
	status := uint32(wire.StatusAccessDenied)
	if os.Getenv("SMB_FIXTURE_ENDPOINT") != "" {
		status = 0xc000007f // STATUS_DISK_FULL
	}
	write("seed", 0, expected[:enospcBlock], wire.StatusSuccess)
	write("partial", enospcBlock, expected[enospcBlock:], status)
	read(expected[:2*enospcBlock])
	write("zero progress", 2*enospcBlock, expected[2*enospcBlock:], status)
	read(expected[:2*enospcBlock])
	if err := os.Remove(filepath.Join(root, "filler")); err != nil {
		t.Fatal(err)
	}
	write("retry", 2*enospcBlock, expected[2*enospcBlock:], wire.StatusSuccess)
	read(expected)
}

func TestPortLocalFileSizeLimitWire(t *testing.T) {
	root := os.Getenv("SMB_FILE_SIZE_LIMIT_ROOT")
	if root == "" {
		t.Fatal("run this fixture with compare-local-volume-enospc.sh --file-size-limit")
	}
	const limit = 1024
	const prefix = 3
	seed := []byte("seed")
	payload := []byte("abcde")
	overflow := payload[prefix:]
	expected := make([]byte, limit)
	copy(expected, seed)
	copy(expected[limit-prefix:], payload[:prefix])

	write, read := localWriteFixture(t, root)
	status := uint32(wire.StatusAccessDenied)
	pid := strconv.Itoa(os.Getpid())
	if os.Getenv("SMB_FIXTURE_ENDPOINT") != "" {
		status = 0xc0000904 // STATUS_FILE_TOO_LARGE
		pid = os.Getenv("SMB_FILE_SIZE_LIMIT_PID")
		if pid == "" {
			t.Fatal("missing file-size-limited server PID")
		}
	}
	write("seed", 0, seed, wire.StatusSuccess)
	write("partial", limit-prefix, payload, status)
	read(expected)
	write("zero progress", limit, overflow, status)
	read(expected)
	newLimit := strconv.Itoa(limit + len(overflow))
	if output, err := exec.Command("prlimit", "--pid", pid, "--fsize="+newLimit+":").CombinedOutput(); err != nil {
		t.Fatalf("raise file-size limit: %v: %s", err, output)
	}
	write("retry after raising limit", limit, overflow, wire.StatusSuccess)
	read(append(expected, overflow...))
}

func localWriteFixture(t *testing.T, root string) (write func(phase string, offset int, data []byte, status uint32), read func(expected []byte)) {
	t.Helper()
	fc, _, session, tree := localDiskFixtureAt(t, root)
	messageID := uint64(3)
	exchange := func(req []byte, status uint32) []byte {
		t.Helper()
		binary.LittleEndian.PutUint64(req[24:], messageID)
		mustWrite(t, fc, req)
		h, reply := readReply(t, fc)
		if h.Status != status || h.MessageId != messageID || h.Command != binary.LittleEndian.Uint16(req[12:]) {
			t.Fatalf("command %d: status %#x, message %d, want %#x and %d", h.Command, h.Status, h.MessageId, status, messageID)
		}
		messageID++
		return reply[wire.HeaderSize:]
	}
	open := func(name string, disposition uint32) [16]byte {
		t.Helper()
		opened := exchange(buildCreate(session, tree, name, disposition), wire.StatusSuccess)
		if len(opened) < 80 {
			t.Fatalf("short CREATE response: %d bytes", len(opened))
		}
		return [16]byte(opened[64:80])
	}
	// FILE_CREATE without write access returns a read-only local handle on Linux.
	readOnly := open("read-only", wire.FileCreate)
	errorBody := []byte{9, 0, 0, 0, 0, 0, 0, 0}
	if got := exchange(buildWrite(session, tree, readOnly, 0, []byte("x")), wire.StatusAccessDenied); !bytes.Equal(got, errorBody) {
		t.Fatalf("read-only WRITE body: %x, want %x", got, errorBody)
	}
	exchange(buildClose(session, tree, readOnly), wire.StatusSuccess)
	if data, err := os.ReadFile(filepath.Join(root, "read-only")); err != nil || len(data) != 0 {
		t.Fatalf("read-only file: got %d bytes, want 0, read error %v", len(data), err)
	}
	id := open("data", wire.FileOpen)
	t.Cleanup(func() {
		if !t.Failed() {
			exchange(buildClose(session, tree, id), wire.StatusSuccess)
		}
	})
	write = func(phase string, offset int, data []byte, status uint32) {
		t.Helper()
		got := exchange(buildWrite(session, tree, id, uint64(offset), data), status)
		want := errorBody
		if status == wire.StatusSuccess {
			want = wire.WriteResponseAppend(nil, uint32(len(data)))
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s WRITE body: %x, want %x", phase, got, want)
		}
		t.Logf("%s WRITE: status=0x%08x, body=%x", phase, status, got)
	}
	read = func(expected []byte) {
		t.Helper()
		length := len(expected)
		body := exchange(buildRead(session, tree, id, 0, uint32(length)), wire.StatusSuccess)
		if len(body) != 16+length || binary.LittleEndian.Uint32(body[4:]) != uint32(length) ||
			!bytes.Equal(body[16:], expected) {
			t.Fatalf("READ: want %d exact bytes, got a %d-byte response body", length, len(body))
		}
		checkLocalWriteBytes(t, root, expected)
		t.Logf("stored=%d, exact bytes verified over SMB and on disk", length)
	}
	return write, read
}
