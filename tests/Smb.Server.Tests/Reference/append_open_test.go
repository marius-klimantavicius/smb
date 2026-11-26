package server

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortAppendOpen(t *testing.T) {
	fc, root, session, tree := localDiskFixture(t)
	dir, err := os.MkdirTemp(root, "append-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "data.bin")
	name := filepath.Base(dir) + "/data.bin"
	endian := binary.LittleEndian
	messageID := uint64(3)
	exchange := func(request []byte, status uint32) []byte {
		t.Helper()
		endian.PutUint64(request[24:], messageID)
		mustWrite(t, fc, request)
		h, reply := readReply(t, fc)
		if h.Command != endian.Uint16(request[12:]) || h.MessageId != messageID || h.Status != status {
			t.Fatalf("request %d command %d: got %+v, want status %#x", messageID, endian.Uint16(request[12:]), h, status)
		}
		messageID++
		return reply[wire.HeaderSize:]
	}
	create := func(disposition, access uint32) []byte {
		req := buildCreate(session, tree, name, disposition)
		endian.PutUint32(req[88:], access)
		return req
	}

	const appendData = 4 // FILE_APPEND_DATA
	exchange(create(wire.FileOpenIf, appendData), wire.StatusObjectNameNotFound)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent FILE_OPEN_IF: stat error %v", err)
	}

	const seed = "seed"
	if err := os.WriteFile(path, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	body := exchange(create(wire.FileOpenIf, appendData), wire.StatusSuccess)
	if len(body) < 80 || endian.Uint32(body[4:]) != wire.FileOpened || endian.Uint64(body[48:]) != uint64(len(seed)) {
		t.Fatalf("existing FILE_OPEN_IF: %x", body)
	}
	id := [16]byte(body[64:80])
	offset := uint64(len(seed))
	for _, data := range []string{"!", "é"} {
		body = exchange(buildWrite(session, tree, id, offset, []byte(data)), wire.StatusSuccess)
		if len(body) < 8 || endian.Uint32(body[4:]) != uint32(len(data)) {
			t.Fatalf("WRITE at %d, want %d bytes: %x", offset, len(data), body)
		}
		offset += uint64(len(data))
	}
	closeReq := buildClose(session, tree, id)
	endian.PutUint16(closeReq[wire.HeaderSize+2:], wire.CloseFlagPostQueryAttrib)
	body = exchange(closeReq, wire.StatusSuccess)
	if len(body) < 60 || endian.Uint16(body[2:]) != wire.CloseFlagPostQueryAttrib || endian.Uint64(body[48:]) != offset {
		t.Fatalf("post-query CLOSE, want EOF %d: %x", offset, body)
	}

	const readData = 1 // FILE_READ_DATA
	body = exchange(create(wire.FileOpen, readData), wire.StatusSuccess)
	if len(body) < 80 || endian.Uint64(body[48:]) != offset {
		t.Fatalf("reopen, want EOF %d: %x", offset, body)
	}
	id = [16]byte(body[64:80])
	const want = seed + "!é"
	body = exchange(buildRead(session, tree, id, 0, uint32(len(want))), wire.StatusSuccess)
	if len(body) != 16+len(want) || body[2] != wire.HeaderSize+16 || endian.Uint32(body[4:]) != uint32(len(want)) || string(body[16:]) != want {
		t.Fatalf("readback, want %q: %x", want, body)
	}
	exchange(buildClose(session, tree, id), wire.StatusSuccess)

	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("disk bytes %q, want %q (error %v)", got, want, err)
	}
}
