package server

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortCompoundCredits(t *testing.T) {
	root := t.TempDir()
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	// The managed replay redirects newPipeConns to a host with the default credit ceiling.
	server := newTestServer(backend)
	server.maxCredits = defaultMaxCredits
	client, peer := newPipeConns()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	defer serveOn(server, peer)()
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	treeConnect(t, fc, session)
	// Use a nonzero TreeId to distinguish an echoed ID from the reserved zero field.
	treeRequest := buildTreeConnect(session, `\\server\share`)
	binary.LittleEndian.PutUint64(treeRequest[24:], 3)
	mustWrite(t, fc, treeRequest)
	treeReply, _ := readReply(t, fc)
	tree := treeReply.TreeId
	if treeReply.Status != wire.StatusSuccess || tree == 0 {
		t.Fatalf("second tree connect: %+v", treeReply)
	}

	endian := binary.LittleEndian
	messageID := uint64(4)
	native := peer != nil
	type part struct {
		request       []byte
		charge, ask   uint16
		status        uint32
		responseBytes int // Body without the header or alignment.
	}
	exchange := func(label string, parts ...part) [][]byte {
		t.Helper()
		var packet []byte
		for i, p := range parts {
			endian.PutUint16(p.request[6:], p.charge)
			endian.PutUint16(p.request[14:], p.ask)
			endian.PutUint64(p.request[24:], messageID)
			messageID += uint64(p.charge)
			if i+1 < len(parts) {
				aligned := (len(p.request) + 7) &^ 7
				endian.PutUint32(p.request[20:], uint32(aligned))
				packet = append(packet, p.request...)
				packet = append(packet, make([]byte, aligned-len(p.request))...)
			} else {
				packet = append(packet, p.request...)
			}
		}
		mustWrite(t, fc, packet)
		_, response := readReply(t, fc)
		var bodies [][]byte
		for i, p := range parts {
			want := wire.NewHeader(endian.Uint16(p.request[12:]))
			want.Flags = wire.FlagServerToRedir
			if i > 0 {
				want.Flags |= wire.FlagRelatedOps
			}
			want.CreditCharge, want.Credit = p.charge, p.charge
			if !native {
				want.Credit = p.ask
			}
			want.MessageId = endian.Uint64(p.request[24:])
			want.TreeId, want.SessionId = endian.Uint32(p.request[36:]), endian.Uint64(p.request[40:])
			want.Status = p.status
			length := wire.HeaderSize + p.responseBytes
			aligned := length
			if i+1 < len(parts) {
				aligned = (length + 7) &^ 7
				want.NextCommand = uint32(aligned)
			}
			if len(response) < aligned {
				t.Fatalf("%s part %d: response length %d, need %d", label, i, len(response), aligned)
			}
			// Go signs guest replies for recognized sessions. The managed guest has no session key.
			if native && want.SessionId == session {
				want.Flags |= wire.FlagSigned
				copy(want.Signature[:], response[48:64])
				if want.Signature == [16]byte{} {
					t.Fatalf("%s part %d: missing guest reply signature", label, i)
				}
			}
			if !bytes.Equal(response[:wire.HeaderSize], want.Append(nil)) {
				t.Fatalf("%s part %d: got %x, want header %x", label, i, response[:wire.HeaderSize], want.Append(nil))
			}
			if !bytes.Equal(response[length:aligned], make([]byte, aligned-length)) {
				t.Fatalf("%s part %d: padding %x", label, i, response[length:aligned])
			}
			bodies = append(bodies, response[wire.HeaderSize:length])
			response = response[aligned:]
			t.Logf("%s part %d: message=%d charge=%d requested=%d granted=%d status=%#x next=%d",
				label, i, want.MessageId, p.charge, p.ask, want.Credit, want.Status, want.NextCommand)
		}
		if len(response) != 0 {
			t.Fatalf("%s: %d extra response bytes", label, len(response))
		}
		return bodies
	}

	echo := func() []byte {
		h := wire.NewHeader(wire.CmdEcho)
		h.SessionId, h.TreeId = session, tree
		return append(h.Append(nil), 4, 0, 0, 0)
	}
	for _, body := range exchange("ECHO/ECHO", part{echo(), 1, 8, wire.StatusSuccess, 4}, part{echo(), 1, 17, wire.StatusSuccess, 4}) {
		if !bytes.Equal(body, []byte{4, 0, 0, 0}) {
			t.Fatalf("ECHO body: %x", body)
		}
	}

	if !native {
		root = os.Getenv("SMB_FIXTURE_ROOT")
		if root == "" {
			t.Fatal("missing managed disk fixture root")
		}
	}
	dir, err := os.MkdirTemp(root, "compound-credits-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "written.bin")
	create := buildCreate(session, tree, filepath.Base(dir)+"/written.bin", wire.FileOverwriteIf)
	endian.PutUint32(create[88:], 0x0012019f)
	endian.PutUint32(create[96:], 7)
	payload := bytes.Repeat([]byte{0xc3, 0x12, 0xab}, 43691) // 131073 bytes require three credits.
	var inherited [16]byte
	for i := range inherited {
		inherited[i] = 0xff
	}
	write := buildWrite(session, tree, inherited, 0, payload)
	close := buildClose(session, tree, inherited)
	endian.PutUint32(write[16:], wire.FlagRelatedOps)
	endian.PutUint32(close[16:], wire.FlagRelatedOps)
	file := exchange("CREATE/WRITE/CLOSE", part{create, 1, 7, wire.StatusSuccess, 89},
		part{write, 3, 1, wire.StatusSuccess, 16}, part{close, 1, 5, wire.StatusSuccess, 60})
	if endian.Uint32(file[1][4:]) != uint32(len(payload)) || endian.Uint64(file[2][48:]) != uint64(len(payload)) {
		t.Fatal("WRITE count or CLOSE size mismatch")
	}
	onDisk, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(onDisk, payload) {
		t.Fatalf("disk contents differ: length %d, err %v", len(onDisk), err)
	}

	missing := buildCreate(session, tree, filepath.Base(dir)+"/absent", wire.FileOpen)
	skipped := buildClose(^uint64(0), ^uint32(0), inherited)
	endian.PutUint32(skipped[16:], wire.FlagRelatedOps)
	skippedBytes := 0
	if !native {
		skippedBytes = 8
	}
	failed := exchange("missing CREATE/CLOSE", part{missing, 1, 9, wire.StatusObjectNameNotFound, 8},
		part{skipped, 1, 4, wire.StatusObjectNameNotFound, skippedBytes})
	if !bytes.Equal(failed[0], []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("missing CREATE body: %x", failed[0])
	}
	if !native && !bytes.Equal(failed[1], failed[0]) {
		t.Fatalf("skipped CLOSE body: %x", failed[1])
	}
	exchange("subsequent ECHO", part{echo(), 1, 12, wire.StatusSuccess, 4})
}
