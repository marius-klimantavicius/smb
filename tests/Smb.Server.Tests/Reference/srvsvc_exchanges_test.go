package server

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortSrvsvcExchanges(t *testing.T) {
	fc, session := sessionWithIPC(t)
	le := binary.LittleEndian
	messageID := uint64(2)
	exchange := func(request []byte, status uint32) []byte {
		t.Helper()
		le.PutUint64(request[24:], messageID)
		mustWrite(t, fc, request)
		h, reply := readReply(t, fc)
		if h.MessageId != messageID || h.Command != le.Uint16(request[12:]) || h.Status != status {
			t.Fatalf("message %d command %d: got %+v, want status %#x", messageID, le.Uint16(request[12:]), h, status)
		}
		messageID++
		return reply
	}
	treeReply := exchange(buildTreeConnect(session, `\\server\IPC$`), wire.StatusSuccess)
	tree := le.Uint32(treeReply[36:])
	created := exchange(buildCreate(session, tree, "srvsvc", wire.FileOpen), wire.StatusSuccess)
	id := [16]byte(created[wire.HeaderSize+64 : wire.HeaderSize+80])
	check := func(request, wantBody []byte, status uint32) {
		t.Helper()
		if got := exchange(request, status)[wire.HeaderSize:]; !bytes.Equal(got, wantBody) {
			t.Fatalf("message %d command %d: body %x, want %x", messageID-1, le.Uint16(request[12:]), got, wantBody)
		}
	}
	// Use complete client PDUs and distinct RPC call IDs, including among requests of the same type.
	rpc := func(pdu string, call uint32) []byte {
		t.Helper()
		data, err := hex.DecodeString(pdu)
		if err != nil {
			t.Fatal(err)
		}
		le.PutUint32(data[12:], call)
		return data
	}
	const bind = "05000b03100000004800000000000000b810b810000000000100000000000100" +
		"c84f324b7016d30112785a47bf6ee18803000000045d888aeb1cc9119fe808002b10486002000000"
	const enum = "05000003100000004c000000000000003400000000000f0000000200040000000000000004000000" +
		"41003dd8c4dc00000100000001000000040002000000000000000000ffffffff00000000"
	pinnedOracle := vfs.SrvsvcHandler([][2]string{{"IPC$", "Remote IPC"}, {"share", ""}})
	oracle := func(input []byte) []byte {
		if os.Getenv("SMB_FIXTURE_SERVER") != "managed" {
			return pinnedOracle(input)
		}
		if input[2] == 11 {
			const ack = "05000c03100000004400000000000000d016d016b65300000d005c504950455c7372767376630000" +
				"0100000000000000045d888aeb1cc9119fe808002b10486002000000"
			return rpc(ack, le.Uint32(input[12:]))
		}
		return managedSrvsvcEnumeration(pinnedOracle(input))
	}
	write := func(offset uint64, input []byte) {
		t.Helper()
		check(buildWrite(session, tree, id, offset, input), wire.WriteResponseAppend(nil, uint32(len(input))), wire.StatusSuccess)
	}
	read := func(offset uint64, count uint32, want []byte) {
		t.Helper()
		body := wire.ReadResponseAppend(make([]byte, wire.HeaderSize), want)[wire.HeaderSize:]
		check(buildRead(session, tree, id, offset, count), body, wire.StatusSuccess)
	}
	transceive := func(input []byte) {
		t.Helper()
		h := wire.NewHeader(wire.CmdIoctl)
		h.SessionId, h.TreeId, h.Credit = session, tree, 1
		body := make([]byte, 56)
		le.PutUint16(body, 57)
		le.PutUint32(body[4:], wire.FSCTLPipeTransceive)
		copy(body[8:24], id[:])
		le.PutUint32(body[24:], wire.HeaderSize+56)
		le.PutUint32(body[28:], uint32(len(input)))
		const maxOutput = 4096
		le.PutUint32(body[44:], maxOutput)
		le.PutUint32(body[48:], 1)
		request := append(append(h.Append(nil), body...), input...)
		// The pinned parser takes its response flags from the request's MaxOutputResponse field.
		want := wire.IoctlResponseAppend(nil, wire.FSCTLPipeTransceive, id, nil, oracle(input), maxOutput)
		check(request, want, wire.StatusSuccess)
	}

	pendingBind, pendingEnum := rpc(bind, 1), rpc(enum, 3)
	ack, shares := oracle(pendingBind), oracle(pendingEnum)
	write(17, pendingBind)
	transceive(rpc(enum, 2))
	read(23, 13, ack[:13])
	write(31, rpc(bind, 6))
	write(29, pendingEnum)
	transceive(rpc(bind, 4))
	read(11, 4096, ack[13:]) // The earlier response drains before the latest queued request.
	read(2, 71, shares[:71])
	transceive(rpc(enum, 5))
	read(0, 4096, shares[71:])
	check(buildRead(session, tree, id, 0, 1), []byte{9, 0, 0, 0, 0, 0, 0, 0}, wire.StatusEndOfFile)
	exchange(buildClose(session, tree, id), wire.StatusSuccess)
	t.Logf("bind acknowledgment %d bytes, share enumeration %d bytes; both split replies survived PIPE_TRANSCEIVE", len(ack), len(shares))
}
