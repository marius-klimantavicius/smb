package server

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func sessionWithIPC(t *testing.T) (*transport.FramedConn, uint64) {
	t.Helper()
	var client net.Conn
	if endpoint := os.Getenv("SMB_FIXTURE_ENDPOINT"); endpoint != "" {
		var err error
		client, err = net.DialTimeout("tcp", endpoint, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		// The public constructor registers IPC$ alongside the configured share.
		srv, err := New(WithShares(vfs.NewDiskShare("share", newMemBackend())))
		if err != nil {
			t.Fatal(err)
		}
		var peer net.Conn
		client, peer = newPipeConns()
		t.Cleanup(serveOn(srv, peer))
	}
	t.Cleanup(func() { client.Close() })
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	return fc, sessionSetup(t, fc)
}

func TestPortTreeReplies(t *testing.T) {
	fc, session := sessionWithIPC(t)
	messageID := uint64(2)
	exchange := func(name string, request []byte, wantStatus, wantTree uint32, wantBody []byte) {
		t.Helper()
		binary.LittleEndian.PutUint64(request[24:], messageID)
		mustWrite(t, fc, request)
		h, reply := readReply(t, fc)
		if h.Command != binary.LittleEndian.Uint16(request[12:]) || h.MessageId != messageID ||
			h.SessionId != session || h.TreeId != wantTree || h.Status != wantStatus ||
			h.NextCommand != 0 || h.Flags&^wire.FlagSigned != wire.FlagServerToRedir {
			t.Fatalf("%s: unexpected header %+v, want status %#x and tree %d", name, h, wantStatus, wantTree)
		}
		if body := reply[wire.HeaderSize:]; !bytes.Equal(body, wantBody) {
			t.Fatalf("%s: got body %x, want %x", name, body, wantBody)
		}
		messageID++
	}
	connected := wire.TreeConnectResponse{
		ShareType: wire.ShareTypeDisk, ShareFlags: 0x30, Capabilities: 0, MaximalAccess: 0x001f01ff,
	}
	connectedBody := connected.Append(nil)
	errorBody := []byte{9, 0, 0, 0, 0, 0, 0, 0}
	for _, tc := range []struct {
		path         string
		status, tree uint32
		body         []byte
	}{
		{`\\server\share`, wire.StatusSuccess, 0, connectedBody},
		{`\\server\IPC$`, wire.StatusSuccess, 1, connectedBody},
		{`\\server\SHARE`, wire.StatusBadNetworkName, 0, errorBody},
		{`\\server\missing`, wire.StatusBadNetworkName, 0, errorBody},
		{`\\server\share\folder`, wire.StatusSuccess, 2, connectedBody},
		{"share", wire.StatusSuccess, 3, connectedBody},
	} {
		exchange(tc.path, buildTreeConnect(session, tc.path), tc.status, tc.tree, tc.body)
	}

	simpleBody := []byte{4, 0, 0, 0}
	header := wire.NewHeader(wire.CmdTreeDisconnect)
	header.TreeId, header.SessionId, header.Credit = 3, session, 1
	disconnect := append(header.Append(nil), simpleBody...)
	exchange("disconnect", disconnect, wire.StatusSuccess, 3, simpleBody)
	exchange("repeat disconnect", disconnect, wire.StatusNetworkNameDeleted, 3, errorBody)
	header = wire.NewHeader(wire.CmdLogoff)
	header.SessionId, header.Credit = session, 1
	exchange("logoff", append(header.Append(nil), simpleBody...), wire.StatusSuccess, 0, simpleBody)
}

func TestPortNamedPipeTimestamps(t *testing.T) {
	fc, session := sessionWithIPC(t)
	mustWrite(t, fc, buildTreeConnect(session, `\\server\IPC$`))
	h, _ := readReply(t, fc)
	if h.Status != wire.StatusSuccess {
		t.Fatalf("IPC$ tree connect: %#x", h.Status)
	}
	tree := h.TreeId
	messageID := uint64(3)
	exchange := func(t *testing.T, request []byte, minLength int) []byte {
		t.Helper()
		binary.LittleEndian.PutUint64(request[24:], messageID)
		mustWrite(t, fc, request)
		header, reply := readReply(t, fc)
		if header.Status != wire.StatusSuccess || header.MessageId != messageID || len(reply) < minLength {
			t.Fatalf("command %#x: status %#x, response length %d, message id %d", header.Command, header.Status, len(reply), header.MessageId)
		}
		messageID++
		return reply
	}
	for _, path := range []string{"srvsvc", `\srvsvc`, `\PIPE\srvsvc`} {
		t.Run(path, func(t *testing.T) {
			opened := exchange(t, buildCreate(session, tree, path, wire.FileOpen), 152)
			times := [32]byte(opened[72:104])
			le := binary.LittleEndian
			created, accessed := le.Uint64(times[:8]), le.Uint64(times[8:16])
			written, changed := le.Uint64(times[16:24]), le.Uint64(times[24:])
			if created == 0 || created > written || written > accessed || accessed > changed {
				t.Fatalf("pipe open times in sampling order (creation, write, access, change): %d %d %d %d", created, written, accessed, changed)
			}
			id := [16]byte(opened[128:144])
			queried := exchange(t, buildQueryInfo(session, tree, id, wire.FileBasicInfoClass), 112)
			offset := int(le.Uint16(queried[66:68]))
			if offset+32 > len(queried) || !bytes.Equal(queried[offset:offset+32], times[:]) {
				t.Fatal("QUERY_INFO timestamps differ from CREATE")
			}
			closed := exchange(t, buildClose(session, tree, id), 124)
			if !bytes.Equal(closed[72:104], times[:]) {
				t.Fatal("CLOSE timestamps differ from CREATE")
			}
		})
	}
}
