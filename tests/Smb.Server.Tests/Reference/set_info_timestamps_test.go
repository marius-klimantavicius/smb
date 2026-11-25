package server

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type timestampBackend struct {
	vfs.Backend
	updates chan *vfs.SetInfoRequest
}

func (b timestampBackend) Open(ctx context.Context, options vfs.OpenOptions) (vfs.Handle, error) {
	handle, err := b.Backend.Open(ctx, options)
	if err != nil {
		return nil, err
	}
	return timestampHandle{handle, b.updates}, nil
}

type timestampHandle struct {
	vfs.Handle
	updates chan *vfs.SetInfoRequest
}

func (h timestampHandle) SetInfo(ctx context.Context, request *vfs.SetInfoRequest) error {
	h.updates <- request
	return h.Handle.(vfs.SetInfoer).SetInfo(ctx, request)
}

func TestPortSetInfoTimestamps(t *testing.T) {
	root := t.TempDir()
	disk, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	const name = "timestamps"
	if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	backend := timestampBackend{disk, make(chan *vfs.SetInfoRequest, 1)}
	client, server := newPipeConns()
	defer client.Close()
	defer serveOn(newTestServer(backend), server)()
	peer := transport.NewFramedConn(client)
	negotiate(t, peer)
	session := sessionSetup(t, peer)
	tree := treeConnect(t, peer, session)
	mustWrite(t, peer, buildCreate(session, tree, name, wire.FileOpenIf))
	header, reply := readReply(t, peer)
	if header.Status != wire.StatusSuccess {
		t.Fatalf("create: %x", header.Status)
	}
	var id [16]byte
	copy(id[:], reply[128:144])

	cases := []struct {
		name string
		ft   uint64
	}{
		{"normal", wire.TimeToFiletime(time.Date(2024, 1, 2, 3, 4, 5, 123456700, time.UTC))},
		{"zero", 0},
		{"1900", wire.TimeToFiletime(time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC))},
		{"1969", wire.TimeToFiletime(time.Unix(-1, 999999900))},
		{"one", 1},
		{"max", math.MaxUint64},
		{"negative-sub-tick", 3805793549730810323},
	}
	for _, tc := range cases {
		basic := wire.FileBasicInformation{CreationTime: tc.ft, LastAccessTime: tc.ft, LastWriteTime: tc.ft, ChangeTime: tc.ft}
		mustWrite(t, peer, buildSetInfo(session, tree, id, wire.FileBasicInfoClass, basic.Append(nil)))
		if header, _ := readReply(t, peer); header.Status != wire.StatusSuccess {
			t.Fatalf("%s set_info: %x", tc.name, header.Status)
		}
		update := <-backend.updates
		for _, value := range []*time.Time{update.CreationTime, update.LastAccessTime, update.LastWriteTime, update.ChangeTime} {
			if (value == nil) != (tc.ft == 0) || (value != nil && wire.TimeToFiletime(*value) != tc.ft) {
				t.Fatalf("%s callback retained %v for FILETIME %d", tc.name, value, tc.ft)
			}
		}

		file, err := os.Stat(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		modified := file.ModTime()
		mustWrite(t, peer, buildQueryInfo(session, tree, id, wire.FileBasicInfoClass))
		header, reply := readReply(t, peer)
		if header.Status != wire.StatusSuccess {
			t.Fatalf("%s query_info: %x", tc.name, header.Status)
		}
		var result wire.FileBasicInformation
		if err := result.Parse(reply[wire.HeaderSize+8:]); err != nil {
			t.Fatal(err)
		}
		if result.LastWriteTime != wire.TimeToFiletime(modified) {
			t.Fatalf("%s query_info = %d, disk = %v", tc.name, result.LastWriteTime, modified)
		}

		callback := time.Time{}
		if update.LastWriteTime != nil {
			callback = *update.LastWriteTime
		}
		fmt.Printf("PORT_TIMESTAMP %s %d %d %d %d %d %d\n", tc.name, tc.ft, callback.Unix(), callback.Nanosecond(),
			modified.Unix(), modified.Nanosecond(), result.LastWriteTime)
	}
}
