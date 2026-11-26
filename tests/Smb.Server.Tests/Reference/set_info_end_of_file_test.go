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
	seed := []byte("abcdef")
	if body := exchange(buildWrite(session, tree, writer, 0, seed), wire.StatusSuccess); endian.Uint32(body[4:]) != uint32(len(seed)) {
		t.Fatalf("initial WRITE: %x", body)
	}
	for _, step := range []struct {
		size uint64
		want string
	}{
		{3, "abc"},
		{8, afterGrow},
		{0, ""},
	} {
		// Keep the writer open throughout and also check an independent open's CLOSE.
		closeID := writer
		if step.size != 0 {
			closeID = open(wire.FileOpen)
		}
		body := exchange(buildSetInfo(session, tree, writer, wire.FileEndOfFileInformation,
			endian.AppendUint64(nil, step.size)), wire.StatusSuccess)
		if !bytes.Equal(body, []byte{2, 0}) {
			t.Fatalf("SET_INFO(%d): %x", step.size, body)
		}
		length := uint64(len(step.want))
		for _, offset := range []uint64{0, 2, 3, 8} {
			req := buildRead(session, tree, writer, offset, 8)
			if offset >= length {
				exchange(req, wire.StatusEndOfFile)
				continue
			}
			reply := exchange(req, wire.StatusSuccess)
			want := step.want[offset:]
			if len(reply) != 16+len(want) || endian.Uint32(reply[4:]) != uint32(len(want)) ||
				reply[2] != wire.HeaderSize+16 || string(reply[16:]) != want {
				t.Fatalf("SET_INFO(%d), READ(%d, 8): %x, want %x", step.size, offset, reply, want)
			}
		}

		closeReq := buildClose(session, tree, closeID)
		endian.PutUint16(closeReq[wire.HeaderSize+2:], wire.CloseFlagPostQueryAttrib)
		closeBody := exchange(closeReq, wire.StatusSuccess)
		if len(closeBody) != 60 || endian.Uint16(closeBody) != 60 || endian.Uint16(closeBody[2:]) != wire.CloseFlagPostQueryAttrib ||
			endian.Uint64(closeBody[40:]) != length || endian.Uint64(closeBody[48:]) != length || endian.Uint32(closeBody[56:]) != 0x20 {
			t.Fatalf("SET_INFO(%d), CLOSE: %x, want size %d and archive attribute", step.size, closeBody, length)
		}
		t.Logf("SET_INFO(%d) read bytes %x, CLOSE allocation and EOF %d", step.size, step.want, length)
	}
}
