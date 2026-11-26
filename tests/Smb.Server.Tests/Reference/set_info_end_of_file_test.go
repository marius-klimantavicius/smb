package server

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortSetInfoEndOfFileDisk(t *testing.T) {
	disk, err := vfs.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checkSetInfoEndOfFile(t, disk, "abc\x00\x00\x00\x00\x00")
}

func TestPortSetInfoEndOfFileMemory(t *testing.T) {
	// The pinned memory backend accepts growth without extending the file.
	checkSetInfoEndOfFile(t, newMemBackend(), "abc")
}

func checkSetInfoEndOfFile(t *testing.T, backend vfs.Backend, afterGrow string) {
	t.Helper()
	client, peer := newPipeConns()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	defer serveOn(newTestServer(backend), peer)()
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	tree := treeConnect(t, fc, session)

	endian := binary.LittleEndian
	messageID := uint64(3)
	exchange := func(request []byte, status uint32) []byte {
		t.Helper()
		endian.PutUint64(request[24:], messageID)
		mustWrite(t, fc, request)
		h, reply := readReply(t, fc)
		if h.Status != status || h.MessageId != messageID || h.Command != endian.Uint16(request[12:]) {
			t.Fatalf("request %d command %d: got %+v, want status %#x", messageID, endian.Uint16(request[12:]), h, status)
		}
		messageID++
		return reply[wire.HeaderSize:]
	}
	open := func(disposition uint32) [16]byte {
		t.Helper()
		req := buildCreate(session, tree, "resize.bin", disposition)
		endian.PutUint32(req[88:], 0x0012019f) // Read and write access.
		endian.PutUint32(req[96:], 7)          // Share read, write and delete.
		body := exchange(req, wire.StatusSuccess)
		return [16]byte(body[64:80])
	}
	writer := open(wire.FileOverwriteIf)
	write := func(offset uint64, data string) {
		t.Helper()
		body := exchange(buildWrite(session, tree, writer, offset, []byte(data)), wire.StatusSuccess)
		if len(body) != 16 || endian.Uint32(body[4:]) != uint32(len(data)) {
			t.Fatalf("WRITE at %d: %x, want count %d", offset, body, len(data))
		}
	}
	resize := func(size uint64) {
		t.Helper()
		body := exchange(buildSetInfo(session, tree, writer, wire.FileEndOfFileInformation,
			endian.AppendUint64(nil, size)), wire.StatusSuccess)
		if !bytes.Equal(body, []byte{2, 0}) {
			t.Fatalf("SET_INFO(%d): %x", size, body)
		}
	}
	checkState := func(want string) {
		t.Helper()
		length := uint64(len(want))
		info := exchange(buildQueryInfo(session, tree, writer, wire.FileStandardInfoClass), wire.StatusSuccess)
		standard := wire.FileStandardInformation{AllocationSize: length, EndOfFile: length, NumberOfLinks: 1}
		if len(info) != 32 || endian.Uint16(info[2:]) != wire.HeaderSize+8 || endian.Uint32(info[4:]) != 24 ||
			!bytes.Equal(info[8:], standard.Append(nil)) {
			t.Fatalf("QUERY_INFO: %x, want allocation and EOF %d", info, length)
		}
		for _, offset := range []uint64{0, 2, 3, 6, 8, 9, 10} {
			req := buildRead(session, tree, writer, offset, 12)
			if offset >= length {
				exchange(req, wire.StatusEndOfFile)
				continue
			}
			reply := exchange(req, wire.StatusSuccess)
			remaining := want[offset:]
			if len(reply) != 16+len(remaining) || endian.Uint32(reply[4:]) != uint32(len(remaining)) ||
				reply[2] != wire.HeaderSize+16 || string(reply[16:]) != remaining {
				t.Fatalf("READ(%d, 12) with size %d: %x, want %x", offset, length, reply, remaining)
			}
		}
		t.Logf("QUERY_INFO allocation and EOF %d, READ bytes %x", length, want)
	}
	checkClose := func(closeID [16]byte, length uint64) {
		t.Helper()
		closeReq := buildClose(session, tree, closeID)
		endian.PutUint16(closeReq[wire.HeaderSize+2:], wire.CloseFlagPostQueryAttrib)
		closeBody := exchange(closeReq, wire.StatusSuccess)
		if len(closeBody) != 60 || endian.Uint16(closeBody) != 60 || endian.Uint16(closeBody[2:]) != wire.CloseFlagPostQueryAttrib ||
			endian.Uint64(closeBody[40:]) != length || endian.Uint64(closeBody[48:]) != length || endian.Uint32(closeBody[56:]) != 0x20 {
			t.Fatalf("CLOSE: %x, want size %d and archive attribute", closeBody, length)
		}
	}

	write(0, "abcdef")
	write(8, "xy")
	checkState("abcdef\x00\x00xy")
	for _, step := range []struct {
		size uint64
		want string
	}{
		{3, "abc"},
		{8, afterGrow},
	} {
		// Keep the writer open throughout and check that another open observes the resize.
		observer := open(wire.FileOpen)
		resize(step.size)
		checkState(step.want)
		checkClose(observer, uint64(len(step.want)))
	}
	write(9, "z")
	checkState("abc\x00\x00\x00\x00\x00\x00z")
	resize(0)
	checkState("")
	checkClose(writer, 0)
}
