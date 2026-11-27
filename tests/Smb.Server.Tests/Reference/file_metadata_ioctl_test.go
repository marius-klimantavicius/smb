package server

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortFileMetadataIoctl(t *testing.T) {
	fc, root, session, tree := localDiskFixture(t)
	file, err := os.CreateTemp(root, "metadata-ioctl-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file.Name())
	if _, err := file.WriteString("before"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	mustWrite(t, fc, buildCreate(session, tree, filepath.Base(file.Name()), wire.FileOpen))
	header, reply := readReply(t, fc)
	if header.Status != wire.StatusSuccess || len(reply) < wire.HeaderSize+80 {
		t.Fatalf("CREATE: %+v", header)
	}
	id := [16]byte(reply[wire.HeaderSize+64 : wire.HeaderSize+80])
	endian := binary.LittleEndian
	messageID := uint64(4)
	for _, tc := range []struct {
		name        string
		code, limit uint32
	}{
		{"get compression", 0x0009003c, 2},
		{"get object ID", 0x0009009c, 64},
		{"enumerate snapshots", wire.FSCTLSrvEnumerateSnapshots, 4096},
		{"request resume key", wire.FSCTLSrvRequestResumeKey, 32},
	} {
		for _, form := range []struct {
			name                   string
			trailingByte, compound bool
			status                 uint32
		}{
			{"standalone with unused byte", true, false, wire.StatusNotSupported},
			{"standalone empty buffer", false, false, wire.StatusInvalidParameter},
			{"compound empty buffer", false, true, wire.StatusNotSupported},
		} {
			h := wire.NewHeader(wire.CmdIoctl)
			h.SessionId, h.TreeId, h.Credit, h.MessageId = session, tree, 1, messageID
			body := make([]byte, 56)
			endian.PutUint16(body, 57)
			endian.PutUint32(body[4:], tc.code)
			copy(body[8:24], id[:])
			endian.PutUint32(body[44:], tc.limit) // MaxOutputResponse
			endian.PutUint32(body[48:], 1)        // SMB2_0_IOCTL_IS_FSCTL
			if form.compound {
				// MS-SMB2 2.2.31 permits an empty Buffer. The next header is already aligned.
				h.NextCommand = wire.HeaderSize + uint32(len(body))
			} else if form.trailingByte {
				body = append(body, 0) // The pinned Go client includes this unused byte.
			}
			request := append(h.Append(nil), body...)
			if form.compound {
				close := buildClose(session, tree, id)
				endian.PutUint64(close[24:], messageID+1)
				endian.PutUint32(close[16:], wire.FlagRelatedOps)
				request = append(request, close...)
			}
			mustWrite(t, fc, request)
			hdr, reply := readReply(t, fc)
			if hdr.Command != wire.CmdIoctl || hdr.MessageId != messageID || hdr.Status != form.status {
				t.Errorf("%s (%s): IOCTL status %#x, want %#x; command %d, message %d", tc.name, form.name, hdr.Status, form.status, hdr.Command, hdr.MessageId)
			}
			errorEnd := wire.HeaderSize + 8
			if len(reply) < errorEnd || !bytes.Equal(reply[wire.HeaderSize:errorEnd], []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
				t.Fatalf("%s: unexpected error response %x", tc.name, reply)
			}
			if form.compound {
				var last wire.Header
				lastLength := wire.HeaderSize
				if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
					lastLength = errorEnd
				}
				if hdr.NextCommand != uint32(errorEnd) || len(reply) != errorEnd+lastLength {
					t.Fatalf("%s: next command %d in %d bytes", tc.name, hdr.NextCommand, len(reply))
				}
				if err := last.Parse(reply[errorEnd:]); err != nil {
					t.Fatal(err)
				}
				if last.Command != wire.CmdClose || last.MessageId != messageID+1 || last.Status != hdr.Status ||
					last.NextCommand != 0 || last.Flags&wire.FlagRelatedOps == 0 {
					t.Fatalf("%s: unexpected skipped CLOSE %+v", tc.name, last)
				}
				if lastLength == errorEnd && !bytes.Equal(reply[errorEnd+wire.HeaderSize:], reply[wire.HeaderSize:errorEnd]) {
					t.Fatalf("%s: unexpected skipped error body %x", tc.name, reply[errorEnd+wire.HeaderSize:])
				}
				messageID++
			} else if hdr.NextCommand != 0 || len(reply) != errorEnd {
				t.Fatalf("%s: unexpected standalone reply length %d or next command %d", tc.name, len(reply), hdr.NextCommand)
			}
			messageID++
		}
	}
	// Each related CLOSE was skipped. The original handle must still read the same bytes.
	read := buildRead(session, tree, id, 0, 6)
	endian.PutUint64(read[24:], messageID)
	mustWrite(t, fc, read)
	header, reply = readReply(t, fc)
	if header.Status != wire.StatusSuccess || len(reply) != wire.HeaderSize+16+6 || string(reply[wire.HeaderSize+16:]) != "before" {
		t.Fatalf("readback: status %#x, reply %x", header.Status, reply)
	}
	close := buildClose(session, tree, id)
	endian.PutUint64(close[24:], messageID+1)
	mustWrite(t, fc, close)
	if hdr, _ := readReply(t, fc); hdr.Status != wire.StatusSuccess {
		t.Fatalf("final CLOSE: status %#x", hdr.Status)
	}
}
