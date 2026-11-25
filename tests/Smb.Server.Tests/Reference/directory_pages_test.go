package server

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestPortDirectoryPages(t *testing.T) {
	endpoint := os.Getenv("SMB_FIXTURE_ENDPOINT")
	var root string
	var client net.Conn
	if endpoint == "" {
		root = t.TempDir()
		backend, err := vfs.NewLocalBackend(root)
		if err != nil {
			t.Fatal(err)
		}
		var peer net.Conn
		client, peer = newPipeConns()
		defer serveOn(newTestServer(backend), peer)()
	} else {
		root = os.Getenv("SMB_FIXTURE_ROOT")
		if root == "" {
			t.Fatal("missing fixture root")
		}
		var err error
		client, err = net.DialTimeout("tcp", endpoint, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(root, "directory-pages-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	names := []string{"a.txt", "b.txt", "é.txt"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(directory, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	tree := treeConnect(t, fc, session)
	mustWrite(t, fc, buildCreate(session, tree, filepath.Base(directory), wire.FileOpen))
	header, response := readReply(t, fc)
	if header.Status != wire.StatusSuccess || len(response) < 144 {
		t.Fatalf("open status %x, response length %d", header.Status, len(response))
	}
	var id [16]byte
	copy(id[:], response[128:144])
	endian := binary.LittleEndian
	const directoryInfo = wire.FileDirectoryInformation
	const idBoth = wire.FileIdBothDirectoryInformation
	for i, tc := range []struct {
		name, pattern string
		class, flags  byte
		budget        uint32
		expected      []string
		compound      bool
	}{
		{"small", "*", directoryInfo, 0, 73, nil, false},
		{"retry", "*", directoryInfo, 0, 74, names[:1], false},
		{"finished", "b.txt", directoryInfo, 0, 4096, nil, false},
		{"restart-single", "*", directoryInfo, wire.QueryDirRestartScans | wire.QueryDirReturnSingle, 4096, names, false},
		{"reopen-index", "*", directoryInfo, wire.QueryDirReopen | wire.QueryDirIndexSpecified, 4096, names, false},
		{"unicode-small", "é.txt", directoryInfo, wire.QueryDirRestartScans, 75, nil, false},
		{"unicode-retry", "é.txt", directoryInfo, 0, 76, names[2:], false},
		{"id-both", "*", idBoth, wire.QueryDirRestartScans, 114, names[:1], false},
		{"compound", "a.txt", directoryInfo, wire.QueryDirRestartScans, 4096, names[:1], true},
	} {
		request := buildQueryDirectory(session, tree, id, tc.pattern)
		request[66], request[67] = tc.class, tc.flags
		if tc.flags&wire.QueryDirIndexSpecified != 0 {
			endian.PutUint32(request[68:], 1)
		}
		endian.PutUint32(request[92:], tc.budget)
		endian.PutUint64(request[24:], uint64(20+2*i))
		hdr, msg, base := sendQuery(t, fc, session, tree, request, tc.compound)
		if hdr.Command != wire.CmdQueryDirectory {
			t.Fatalf("%s: command %d", tc.name, hdr.Command)
		}
		if tc.expected == nil {
			if hdr.Status != wire.StatusNoMoreFiles {
				t.Fatalf("%s: status %x", tc.name, hdr.Status)
			}
			t.Logf("%s: no more files", tc.name)
			continue
		}
		if hdr.Status != wire.StatusSuccess || len(msg) < base+72 {
			t.Fatalf("%s: status %x, response length %d", tc.name, hdr.Status, len(msg))
		}
		body := msg[base+64:]
		offset := int(endian.Uint16(body[2:]))
		size := int(endian.Uint32(body[4:]))
		data := body[8:]
		if len(data) != size {
			t.Fatalf("%s: payload size %d, field %d", tc.name, len(data), size)
		}
		fixed := wire.FileDirInfoMinSize
		if tc.class == idBoth {
			fixed = wire.FileIdBothDirInfoMinSize
		}
		for index, want := range tc.expected {
			wireName := wire.UTF16ToBytes(want)
			span := (fixed + len(wireName) + 7) &^ 7
			if len(data) < span || int(endian.Uint32(data[60:])) != len(wireName) || !bytes.Equal(data[fixed:fixed+len(wireName)], wireName) {
				t.Fatalf("%s: entry %d differs from %q", tc.name, index, want)
			}
			next := 0
			if index+1 < len(tc.expected) {
				next = span
			}
			if int(endian.Uint32(data)) != next {
				t.Fatalf("%s: entry %d next offset %d, want %d", tc.name, index, endian.Uint32(data), next)
			}
			data = data[span:]
		}
		if len(data) != 0 {
			t.Fatalf("%s: %d unexpected bytes", tc.name, len(data))
		}
		t.Logf("%s: names %v, bytes %d, offset %d, header at %d", tc.name, tc.expected, size, offset, base)
		if offset != base+72 {
			t.Errorf("%s: output offset %d, pinned Go offset %d", tc.name, offset, base+72)
		}
	}
	// Compare ordinary and compound QUERY_INFO with the same open directory.
	for i, compound := range []bool{false, true} {
		req := buildQueryInfo(session, tree, id, wire.FileStandardInfoClass)
		endian.PutUint64(req[24:], uint64(42+2*i))
		hdr, msg, base := sendQuery(t, fc, session, tree, req, compound)
		if hdr.Command != wire.CmdQueryInfo || hdr.Status != wire.StatusSuccess || len(msg) != base+72+24 {
			t.Fatalf("QUERY_INFO command %d status %x, length %d", hdr.Command, hdr.Status, len(msg))
		}
		body := msg[base+64:]
		if endian.Uint32(body[4:]) != 24 || body[8+21] != 1 {
			t.Fatal("expected directory standard information")
		}
		offset := int(endian.Uint16(body[2:]))
		t.Logf("QUERY_INFO: bytes 24, offset %d, header at %d", offset, base)
		if offset != base+72 {
			t.Errorf("QUERY_INFO: offset %d, pinned Go offset %d", offset, base+72)
		}
	}
}

func sendQuery(t *testing.T, fc *transport.FramedConn, session uint64, tree uint32, request []byte, compound bool) (wire.Header, []byte, int) {
	t.Helper()
	if compound {
		echo := wire.NewHeader(wire.CmdEcho)
		echo.SessionId, echo.TreeId = session, tree
		echo.MessageId = binary.LittleEndian.Uint64(request[24:]) - 1
		echo.Credit, echo.NextCommand = 1, 72
		prefix := append(echo.Append(nil), 4, 0, 0, 0, 0, 0, 0, 0)
		request = append(prefix, request...)
	}
	mustWrite(t, fc, request)
	hdr, msg := readReply(t, fc)
	if !compound {
		return hdr, msg, 0
	}
	if hdr.Command != wire.CmdEcho || hdr.Status != wire.StatusSuccess || hdr.NextCommand != 72 || len(msg) < 72+64 {
		t.Fatalf("compound ECHO command %d status %x, next %d, length %d", hdr.Command, hdr.Status, hdr.NextCommand, len(msg))
	}
	base := int(hdr.NextCommand)
	if err := hdr.Parse(msg[base:]); err != nil {
		t.Fatal(err)
	}
	return hdr, msg, base
}
