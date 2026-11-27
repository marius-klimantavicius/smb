package server

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func localDiskFixture(t *testing.T) (*transport.FramedConn, string, uint64, uint32) {
	t.Helper()
	return localDiskFixtureAt(t, "")
}

func localDiskFixtureAt(t *testing.T, root string) (*transport.FramedConn, string, uint64, uint32) {
	t.Helper()
	endpoint := os.Getenv("SMB_FIXTURE_ENDPOINT")
	var client net.Conn
	if endpoint == "" {
		if root == "" {
			root = t.TempDir()
		}
		backend, err := vfs.NewLocalBackend(root)
		if err != nil {
			t.Fatal(err)
		}
		var peer net.Conn
		client, peer = newPipeConns()
		t.Cleanup(serveOn(newTestServer(backend), peer))
	} else {
		if root == "" {
			root = os.Getenv("SMB_FIXTURE_ROOT")
		}
		if root == "" {
			t.Fatal("missing fixture root")
		}
		var err error
		client, err = net.DialTimeout("tcp", endpoint, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { client.Close() })
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	tree := treeConnect(t, fc, session)
	return fc, root, session, tree
}

func TestPortDirectoryPages(t *testing.T) {
	fc, root, session, tree := localDiskFixture(t)
	directory, err := os.MkdirTemp(root, "directory-pages-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	names := []string{"a.txt", "b.txt", "é.txt"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("abc"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, fc, buildCreate(session, tree, filepath.Base(directory), wire.FileOpen))
	header, response := readReply(t, fc)
	if header.Status != wire.StatusSuccess || len(response) < 144 {
		t.Fatalf("open status %x, response length %d", header.Status, len(response))
	}
	var id [16]byte
	copy(id[:], response[128:144])
	endian := binary.LittleEndian
	t.Run("regular file enumeration", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("checks Linux ENOTDIR mapping")
		}
		open := buildCreate(session, tree, filepath.Join(filepath.Base(directory), names[0]), wire.FileOpen)
		endian.PutUint64(open[24:], 15)
		mustWrite(t, fc, open)
		hdr, reply := readReply(t, fc)
		if hdr.Status != wire.StatusSuccess || len(reply) < 144 {
			t.Fatalf("regular file open: status %x, length %d", hdr.Status, len(reply))
		}
		fileID := [16]byte(reply[128:144])
		query := buildQueryDirectory(session, tree, fileID, "*")
		endian.PutUint64(query[24:], 16)
		mustWrite(t, fc, query)
		hdr, _ = readReply(t, fc)
		if hdr.Command != wire.CmdQueryDirectory || hdr.Status != wire.StatusAccessDenied {
			t.Fatalf("regular file enumeration: command %d, status %x, want ACCESS_DENIED", hdr.Command, hdr.Status)
		}
		close := buildClose(session, tree, fileID)
		endian.PutUint64(close[24:], 17)
		mustWrite(t, fc, close)
		hdr, _ = readReply(t, fc)
		if hdr.Status != wire.StatusSuccess {
			t.Fatalf("regular file close: status %x", hdr.Status)
		}
	})
	const directoryInfo = wire.FileDirectoryInformation
	const idBoth = wire.FileIdBothDirectoryInformation
	managed := os.Getenv("SMB_FIXTURE_SERVER") == "managed"
	for i, tc := range []struct {
		name, pattern string
		class, flags  byte
		budget        uint32
		expected      []string
		compound      bool
	}{
		{"no-match", "missing*.txt", directoryInfo, 0, 4096, nil, false},
		{"retry-after-no-match", "b.txt", directoryInfo, 0, 4096, names[1:2], false},
		{"small", "*", directoryInfo, wire.QueryDirRestartScans, 73, nil, false},
		{"retry", "*", directoryInfo, 0, 74, names[:1], false},
		{"finished", "b.txt", directoryInfo, 0, 4096, nil, false},
		{"restart-single", "*", directoryInfo, wire.QueryDirRestartScans | wire.QueryDirReturnSingle, 4096, names, false},
		{"reopen-index", "*", directoryInfo, wire.QueryDirReopen | wire.QueryDirIndexSpecified, 4096, names, false},
		{"unicode-small", "é.txt", directoryInfo, wire.QueryDirRestartScans, 75, nil, false},
		{"unicode-retry", "é.txt", directoryInfo, 0, 76, names[2:], false},
		{"id-both", "*", idBoth, wire.QueryDirRestartScans, 114, names[:1], false},
		{"compound", "a.txt", directoryInfo, wire.QueryDirRestartScans, 4096, names[:1], true},
		{"changed-pattern-and-class", "b.txt", idBoth, 0, 4096, nil, false},
		{"index-only-after-success", "", idBoth, wire.QueryDirIndexSpecified, 4096, nil, false},
		{"reopen-empty-pattern", "", idBoth, wire.QueryDirReopen, 4096, names, false},
		// The pinned server uses FileDirectoryInformation records for every class except FileIdBoth.
		{"restart-names-information", "b.txt", 0x0c, wire.QueryDirRestartScans, 4096, names[1:2], false},
		{"restart-no-match", "other*.txt", idBoth, wire.QueryDirRestartScans, 4096, nil, false},
		{"retry-empty-pattern", "", directoryInfo, 0, 4096, names, false},
	} {
		status := uint32(wire.StatusNoMoreFiles)
		if managed {
			switch tc.name {
			case "small":
				status = wire.StatusBufferTooSmall
			case "finished":
				tc.expected = names[1:]
			case "restart-single":
				tc.expected = names[:1]
			case "unicode-small":
				tc.expected = names[2:]
			case "unicode-retry":
				tc.expected = nil
			}
		}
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
			if hdr.Status != status {
				t.Fatalf("%s: status %x, want %x", tc.name, hdr.Status, status)
			}
			t.Logf("%s: status %x", tc.name, status)
			continue
		}
		if hdr.Status != wire.StatusSuccess || len(msg) < base+72 {
			t.Fatalf("%s: status %x, response length %d", tc.name, hdr.Status, len(msg))
		}
		body := msg[base+64:]
		offset := int(endian.Uint16(body[2:]))
		size := int(endian.Uint32(body[4:]))
		data := body[8:]
		if len(data) != size || managed && size > int(tc.budget) {
			t.Fatalf("%s: payload size %d, field %d", tc.name, len(data), size)
		}
		fixed, nameLengthOffset := wire.FileDirInfoMinSize, 60
		if tc.class == idBoth {
			fixed = wire.FileIdBothDirInfoMinSize
		}
		if managed && tc.class == 0x0c {
			fixed, nameLengthOffset = 12, 8
		}
		for index, want := range tc.expected {
			wireName := wire.UTF16ToBytes(want)
			span := (fixed + len(wireName) + 7) &^ 7
			if managed && index+1 == len(tc.expected) && span > len(data) {
				span = fixed + len(wireName)
			}
			if span < fixed+len(wireName) || len(data) < span || int(endian.Uint32(data[nameLengthOffset:])) != len(wireName) || !bytes.Equal(data[fixed:fixed+len(wireName)], wireName) {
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
		if want := responseBufferOffset(base, 72); offset != want {
			t.Errorf("%s: output offset %d, want %d", tc.name, offset, want)
		}
	}
	t.Run("independent scans across directory changes", func(t *testing.T) {
		open := buildCreate(session, tree, filepath.Base(directory), wire.FileOpen)
		endian.PutUint64(open[24:], 100)
		mustWrite(t, fc, open)
		hdr, response := readReply(t, fc)
		if hdr.Status != wire.StatusSuccess || len(response) < 144 {
			t.Fatalf("second directory open: status %x, length %d", hdr.Status, len(response))
		}
		var other [16]byte
		copy(other[:], response[128:144])
		if other == id {
			t.Fatal("both directory opens returned the same file ID")
		}

		const name = "scan-change.txt"
		diskPath := filepath.Join(directory, name)
		messageID := uint64(101)
		// A negative size expects NO_MORE_FILES. Otherwise check the complete single record.
		query := func(fileID [16]byte, flags byte, size int) {
			t.Helper()
			req := buildQueryDirectory(session, tree, fileID, name)
			req[67] = flags
			endian.PutUint64(req[24:], messageID)
			messageID++
			mustWrite(t, fc, req)
			hdr, msg := readReply(t, fc)
			if size < 0 {
				if hdr.Status != wire.StatusNoMoreFiles {
					t.Fatalf("query %d: status %x, want NO_MORE_FILES", hdr.MessageId, hdr.Status)
				}
				return
			}
			encoded := wire.UTF16ToBytes(name)
			recordSize := (wire.FileDirInfoMinSize + len(encoded) + 7) &^ 7
			if hdr.Status != wire.StatusSuccess || len(msg) != 72+recordSize ||
				endian.Uint16(msg[66:]) != 72 || int(endian.Uint32(msg[68:])) != recordSize {
				t.Fatalf("query %d: status %x, length %d", hdr.MessageId, hdr.Status, len(msg))
			}
			record := msg[72:]
			if endian.Uint32(record) != 0 || endian.Uint64(record[40:]) != uint64(size) ||
				int(endian.Uint32(record[60:])) != len(encoded) || !bytes.Equal(record[64:64+len(encoded)], encoded) {
				t.Fatalf("query %d: expected single entry %q with size %d", hdr.MessageId, name, size)
			}
		}

		query(other, 0, -1) // No match on a fresh handle.
		if err := os.WriteFile(diskPath, []byte("abc"), 0600); err != nil {
			t.Fatal(err)
		}
		query(other, 0, 3) // Retry without restart sees the new file.
		query(id, 0, -1)   // The first handle has exhausted its previous search.
		query(id, wire.QueryDirRestartScans, 3)
		if err := os.WriteFile(diskPath, []byte("abcdef"), 0600); err != nil {
			t.Fatal(err)
		}
		query(id, wire.QueryDirReopen, 6)
		query(other, 0, -1) // Reopening the first scan leaves the other exhausted.
		query(other, wire.QueryDirRestartScans, 6)
		req := buildClose(session, tree, other)
		endian.PutUint64(req[24:], messageID)
		mustWrite(t, fc, req)
		hdr, _ = readReply(t, fc)
		if hdr.Status != wire.StatusSuccess {
			t.Fatalf("second directory close: status %x", hdr.Status)
		}
	})
	t.Run("large directory page", func(t *testing.T) {
		const count = 160
		prefix := "large-" + strings.Repeat("a", 210)
		names := make([]string, count)
		for i := range names {
			names[i] = fmt.Sprintf("%s%03d", prefix, i)
			if err := os.WriteFile(filepath.Join(directory, names[i]), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		req := buildQueryDirectory(session, tree, id, "large-*")
		req[66], req[67] = directoryInfo, wire.QueryDirRestartScans
		endian.PutUint32(req[92:], 96*1024)
		endian.PutUint64(req[24:], 1300)
		hdr, msg, base := sendQuery(t, fc, session, tree, req, false)
		stride := (wire.FileDirInfoMinSize + len(wire.UTF16ToBytes(names[0])) + 7) &^ 7
		if hdr.Status != wire.StatusSuccess || len(msg) != base+72+count*stride {
			t.Fatalf("large directory page: status %x, length %d, want %d", hdr.Status, len(msg), base+72+count*stride)
		}
		body := msg[base+64:]
		if int(endian.Uint16(body[2:])) != base+72 || int(endian.Uint32(body[4:])) != count*stride {
			t.Fatal("large directory page header differs")
		}
		for i, name := range names {
			record := body[8+i*stride : 8+(i+1)*stride]
			next := stride
			if i+1 == count {
				next = 0
			}
			encoded := wire.UTF16ToBytes(name)
			if int(endian.Uint32(record)) != next || int(endian.Uint32(record[60:])) != len(encoded) ||
				!bytes.Equal(record[wire.FileDirInfoMinSize:wire.FileDirInfoMinSize+len(encoded)], encoded) {
				t.Fatalf("large directory page record %d differs", i)
			}
		}
	})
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
		if want := responseBufferOffset(base, 72); offset != want {
			t.Errorf("QUERY_INFO: offset %d, want %d", offset, want)
		}
	}
	t.Run("filesystem information", func(t *testing.T) {
		checkFilesystemInformation(t, fc, session, tree, id)
	})
	t.Run("commands skipped after missing file", func(t *testing.T) {
		var relatedID [16]byte
		for i := range relatedID {
			relatedID[i] = 0xff
		}
		const errorEnd = wire.HeaderSize + 8
		errorBody := []byte{9, 0, 0, 0, 0, 0, 0, 0}
		skippedSize := wire.HeaderSize
		if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
			skippedSize = errorEnd
		}
		for i, withQuery := range []bool{false, true} {
			firstID := uint64(300 + 3*i)
			requests := [][]byte{buildCreate(session, tree, filepath.Base(directory)+"\\missing.txt", wire.FileOpen)}
			if withQuery {
				query := buildQueryInfo(^uint64(0), ^uint32(0), relatedID, wire.FileAllInformation)
				requests = append(requests, query[:wire.HeaderSize+40])
			}
			requests = append(requests, buildClose(^uint64(0), ^uint32(0), relatedID))
			var packet []byte
			for n, request := range requests {
				endian.PutUint64(request[24:], firstID+uint64(n))
				if n != 0 {
					endian.PutUint32(request[16:], wire.FlagRelatedOps)
				}
				if n+1 == len(requests) {
					packet = append(packet, request...)
				} else {
					next := (len(request) + 7) &^ 7
					endian.PutUint32(request[20:], uint32(next))
					packet = append(packet, request...)
					packet = append(packet, make([]byte, next-len(request))...)
				}
			}
			mustWrite(t, fc, packet)

			first, reply := readReply(t, fc)
			if first.Command != wire.CmdCreate || first.Status != wire.StatusObjectNameNotFound || first.MessageId != firstID ||
				first.NextCommand != errorEnd || len(reply) != errorEnd+(len(requests)-1)*skippedSize ||
				!bytes.Equal(reply[wire.HeaderSize:errorEnd], errorBody) {
				t.Fatalf("missing CREATE with query %v: frame %x", withQuery, reply)
			}
			for n, request := range requests[1:] {
				var skipped wire.Header
				offset := errorEnd + n*skippedSize
				if err := skipped.Parse(reply[offset:]); err != nil {
					t.Fatal(err)
				}
				wantNext := uint32(skippedSize)
				if n+2 == len(requests) {
					wantNext = 0
				}
				if skipped.Command != endian.Uint16(request[12:]) || skipped.Status != first.Status ||
					skipped.Flags&wire.FlagRelatedOps == 0 || skipped.NextCommand != wantNext ||
					skipped.MessageId != endian.Uint64(request[24:]) || skipped.SessionId != ^uint64(0) || skipped.TreeId != ^uint32(0) {
					t.Fatalf("unexpected skipped header at %d: %+v", offset, skipped)
				}
				if skippedSize == errorEnd && !bytes.Equal(reply[offset+wire.HeaderSize:offset+skippedSize], errorBody) {
					t.Fatalf("unexpected skipped error body at %d: %x", offset, reply[offset:offset+skippedSize])
				}
			}
		}
	})
	path := filepath.Join(directory, "a.txt")
	stamp := time.Date(2023, 2, 3, 4, 5, 6, 123456700, time.UTC)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	open := buildCreate(session, tree, filepath.Base(directory)+"/a.txt", wire.FileOpen)
	endian.PutUint64(open[24:], 2000)
	mustWrite(t, fc, open)
	hdr, msg := readReply(t, fc)
	if hdr.Status != wire.StatusSuccess || len(msg) < 144 {
		t.Fatalf("open status %x, response length %d", hdr.Status, len(msg))
	}
	var fileID [16]byte
	copy(fileID[:], msg[128:144])
	t.Run("file information", func(t *testing.T) {
		checkFileInformation(t, fc, session, tree, fileID, stat)
	})
	t.Run("empty input QUERY_INFO minimum", func(t *testing.T) {
		for i, compound := range []bool{false, true} {
			req := buildQueryInfo(session, tree, fileID, wire.FileAllInformation)[:wire.HeaderSize+40]
			messageID := uint64(2010 + 2*i)
			endian.PutUint64(req[24:], messageID)
			hdr, msg, base := sendQuery(t, fc, session, tree, req, compound)
			if hdr.Command != wire.CmdQueryInfo || hdr.MessageId != messageID || hdr.NextCommand != 0 {
				t.Fatalf("40-byte QUERY_INFO with preceding ECHO %v: frame %x", compound, msg)
			}
			body := msg[base+wire.HeaderSize:]
			if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
				// The Windows redirector sends the fixed fields without a trailing buffer byte.
				const infoSize = 101
				if hdr.Status != wire.StatusSuccess || len(body) != 8+infoSize || endian.Uint16(body) != 9 ||
					endian.Uint16(body[2:]) != 72 || endian.Uint32(body[4:]) != infoSize ||
					endian.Uint64(body[8+48:]) != uint64(stat.Size()) {
					t.Fatalf("40-byte QUERY_INFO with preceding ECHO %v: expected file metadata, got %x", compound, msg)
				}
			} else if hdr.Status != wire.StatusInvalidParameter || !bytes.Equal(body, []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
				t.Fatalf("pinned 40-byte QUERY_INFO with preceding ECHO %v: frame %x", compound, msg)
			}
		}
	})
	t.Run("read offsets", func(t *testing.T) {
		for i, compound := range []bool{false, true} {
			req := buildRead(session, tree, fileID, 0, 32)
			endian.PutUint64(req[24:], uint64(2002+2*i))
			hdr, msg, base := sendQuery(t, fc, session, tree, req, compound)
			if hdr.Command != wire.CmdRead || hdr.Status != wire.StatusSuccess || len(msg) != base+80+3 {
				t.Fatalf("READ command %d status %x, length %d", hdr.Command, hdr.Status, len(msg))
			}
			body := msg[base+64:]
			if endian.Uint32(body[4:]) != 3 || !bytes.Equal(body[16:], []byte("abc")) {
				t.Fatalf("READ payload = %x", body)
			}
			offset := int(endian.Uint16(body[2:]))
			want := responseBufferOffset(base, 80)
			if offset != want {
				t.Errorf("READ offset %d, want %d", offset, want)
			}
			t.Logf("READ: bytes 3, offset %d, header at %d", offset, base)
		}
	})
}

func checkFilesystemInformation(t *testing.T, fc *transport.FramedConn, session uint64, tree uint32, id [16]byte) {
	t.Helper()
	endian := binary.LittleEndian
	size := make([]byte, 24)
	endian.PutUint64(size, 1<<40)
	endian.PutUint64(size[8:], 1<<39)
	endian.PutUint32(size[16:], 65537)
	attributes := append([]byte{5, 0, 2, 0, 6, 0, 0, 0, 6, 0, 0, 0}, wire.UTF16ToBytes("SMB")...)
	if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
		endian.PutUint32(attributes[4:], 255)
	}
	checkInformationClasses(t, fc, session, tree, id, wire.InfoFilesystem, map[byte][]byte{
		wire.FileFsSizeInformation:      size,
		wire.FileFsAttributeInformation: attributes,
		wire.FileFsVolumeInformation:    append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 16, 0, 0, 0}, wire.UTF16ToBytes("SMBShare")...),
	})
}

func checkFileInformation(t *testing.T, fc *transport.FramedConn, session uint64, tree uint32, id [16]byte, stat os.FileInfo) {
	t.Helper()
	ts := wire.TimeToFiletime(stat.ModTime())
	basic := wire.FileBasicInformation{CreationTime: ts, LastAccessTime: ts, LastWriteTime: ts, FileAttributes: 0x20}
	size := uint64(stat.Size())
	standard := wire.FileStandardInformation{AllocationSize: size, EndOfFile: size, NumberOfLinks: 1}
	if stat.IsDir() {
		basic.FileAttributes = 0x10
		standard.Directory = 1
	}
	network := make([]byte, 56)
	copy(network, basic.Append(nil)[:32])
	binary.LittleEndian.PutUint64(network[32:], size)
	binary.LittleEndian.PutUint64(network[40:], size)
	binary.LittleEndian.PutUint32(network[48:], basic.FileAttributes)
	all := wire.FileAllInformationAppend(nil, basic, standard)
	if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
		all = append(all, make([]byte, 17)...)
	}
	checkInformationClasses(t, fc, session, tree, id, wire.InfoFile, map[byte][]byte{
		wire.FileBasicInfoClass:         basic.Append(nil),
		wire.FileStandardInfoClass:      standard.Append(nil),
		wire.FileAllInformation:         all,
		wire.FileNetworkOpenInformation: network,
	})
}

func checkInformationClasses(t *testing.T, fc *transport.FramedConn, session uint64, tree uint32, id [16]byte, infoType byte, expected map[byte][]byte) {
	t.Helper()
	endian := binary.LittleEndian
	checked := 0
	managed := os.Getenv("SMB_FIXTURE_SERVER") == "managed"
	errorBody := []byte{9, 0, 0, 0, 0, 0, 0, 0}
	for class := 0; class <= 255; class++ {
		const alternateName, stream, normalizedName = 21, 22, 48
		if managed && infoType == wire.InfoFile && class == stream {
			// Stream records and the directory case are covered by the signed standalone fixture.
			continue
		}
		want := expected[byte(class)]
		budgets := []int{128}
		if want != nil {
			for n := 0; n <= len(want)+1; n++ {
				budgets = append(budgets, n)
			}
		}
		for _, n := range budgets {
			for _, compound := range []bool{false, true} {
				req := buildQueryInfo(session, tree, id, byte(class))
				req[66] = infoType
				endian.PutUint32(req[68:], uint32(n))
				endian.PutUint64(req[24:], uint64(3000+2*checked)+uint64(infoType)*10000)
				started := time.Now()
				hdr, msg, base := sendQuery(t, fc, session, tree, req, compound)
				checked++
				if hdr.Command != wire.CmdQueryInfo || hdr.MessageId != endian.Uint64(req[24:]) {
					t.Fatalf("class %d: reply command %d, message ID %d", class, hdr.Command, hdr.MessageId)
				}
				if want == nil {
					expect := uint32(wire.StatusInvalidParameter)
					if managed && infoType == wire.InfoFile && (class == alternateName || class == normalizedName) {
						expect = wire.StatusNotSupported
					}
					if hdr.Status != expect {
						t.Fatalf("class %d: %x", class, hdr.Status)
					}
					continue
				}
				if managed && infoType == wire.InfoFile && byte(class) == wire.FileAllInformation && n < 100 {
					const infoLengthMismatch = 0xc0000004
					if hdr.Status != infoLengthMismatch || !bytes.Equal(msg[base+wire.HeaderSize:], errorBody) {
						t.Fatalf("class %d budget %d: expected length mismatch, got %x", class, n, msg)
					}
					continue
				}
				if hdr.Status != wire.StatusSuccess {
					t.Fatalf("class %d length %d: %x", class, n, hdr.Status)
				}
				payloadSize := min(n, len(want))
				if len(msg) != base+72+payloadSize {
					t.Fatalf("class %d budget %d compound %v: got length %d, want %d", class, n, compound, len(msg), base+72+payloadSize)
				}
				body := msg[base+64:]
				// LocalBackend samples the change time anew for every Stat. Check the
				// returned low-order bytes against the request interval even at a partial cutoff.
				if infoType == wire.InfoFile && byte(class) != wire.FileStandardInfoClass && payloadSize > 24 {
					width := min(payloadSize-24, 8)
					var low [8]byte
					copy(low[:], body[8+24:8+24+width])
					mask := ^uint64(0) >> ((8 - width) * 8)
					from := wire.TimeToFiletime(started.Add(-time.Millisecond))
					until := wire.TimeToFiletime(time.Now().Add(time.Millisecond))
					delta := (endian.Uint64(low[:]) - from) & mask
					if delta > until-from {
						t.Fatalf("class %d budget %d: change time outside request interval", class, n)
					}
					copy(want[24:24+width], low[:width])
				}
				if endian.Uint16(body) != 9 || endian.Uint16(body[2:]) != uint16(responseBufferOffset(base, 72)) || endian.Uint32(body[4:]) != uint32(payloadSize) ||
					!bytes.Equal(body[8:], want[:payloadSize]) {
					t.Fatalf("class %d length %d compound %v: %x", class, n, compound, msg[base+64:])
				}
			}
		}
	}
	t.Logf("matched %d replies across 256 classes", checked)
}

func responseBufferOffset(commandStart, offset int) int {
	if os.Getenv("SMB_FIXTURE_SERVER") == "managed" {
		return offset
	}
	return commandStart + offset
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
