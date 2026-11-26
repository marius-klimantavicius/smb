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

func TestPortTreeReplies(t *testing.T) {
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
	session := sessionSetup(t, fc)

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
