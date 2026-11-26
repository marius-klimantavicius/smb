// Copy into smb/server at d07dc723a2926177b4bc20c806d95cb2c3b1c70a and run:
// GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortCodecBuffers$' -v ./smb/server
// Save stdout lines starting with codec- to codec-buffers.tsv.
package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"iter"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type codecDirectory struct {
	vfs.Handle
	entries []vfs.FileInfo
}

func (d codecDirectory) Enumerate(context.Context, string) iter.Seq2[vfs.FileInfo, error] {
	return func(yield func(vfs.FileInfo, error) bool) {
		for _, entry := range d.entries {
			if !yield(entry, nil) {
				return
			}
		}
	}
}

func codecBacking(prefixLength, room int) []byte {
	backing := bytes.Repeat([]byte{0xa5}, prefixLength+room)
	for i := range prefixLength {
		backing[i] = byte(0x80 + i%64)
	}
	return backing
}

func TestPortCodecBuffers(t *testing.T) {
	stamp := time.Unix(1, 200)
	handle := codecDirectory{entries: []vfs.FileInfo{
		{Name: "水📄a", Size: 123, CreationTime: stamp, LastAccess: stamp, LastWrite: stamp, ChangeTime: stamp},
		{Name: "é", IsDir: true, CreationTime: stamp, LastAccess: stamp, LastWrite: stamp, ChangeTime: stamp},
	}}
	for _, tc := range []struct {
		name          string
		class         byte
		prefix, room  int
		limit, status uint32
	}{
		{"directory-grow", wire.FileDirectoryInformation, 3, 8 + 64 + 7, 4096, wire.StatusSuccess},
		{"directory-id-both-grow", wire.FileIdBothDirectoryInformation, 3, 8 + 104 + 7, 4096, wire.StatusSuccess},
		{"directory-compound", wire.FileIdBothDirectoryInformation, 136, 8 + 112 + 112 + 2, 4096, wire.StatusSuccess},
		{"directory-empty-budget", wire.FileDirectoryInformation, 3, 7, 79, wire.StatusNoMoreFiles},
	} {
		backing := codecBacking(tc.prefix, tc.room)
		c := conn{out: backing[:tc.prefix]}
		tr := tree{opens: map[[16]byte]*openHandle{{}: {h: handle}}}
		request := make([]byte, wire.HeaderSize+33)
		body := request[wire.HeaderSize:]
		binary.LittleEndian.PutUint16(body, 33)
		body[2] = tc.class
		binary.LittleEndian.PutUint32(body[28:], tc.limit)
		if status := c.handleQueryDirectory(context.Background(), request, &tr); status != tc.status {
			t.Fatalf("%s: directory status %#x", tc.name, status)
		}
		fmt.Printf("codec-%s\t%x\t%x\n", tc.name, c.out, backing)
	}

	first := buildChangeNotifyBody([]notifyEvent{{fileActionAdded, "x"}}, 14)
	for _, tc := range []struct {
		name        string
		room, limit int
	}{
		{"notify-exact-storage", 16, 45},
		{"notify-short-budget", 40, 29},
		{"notify-chained", 38, 48},
	} {
		backing := codecBacking(wire.HeaderSize, len(first)+tc.room)
		written := append(backing[:wire.HeaderSize], first...)
		events := []notifyEvent{{fileActionModified, "水📄"}, {fileActionRemoved, "abc"}}
		out := append(written, buildChangeNotifyBody(events, uint32(tc.limit-len(first)))...)
		fmt.Printf("codec-%s\t%x\t%x\n", tc.name, out, backing)
	}
}
