package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type portNamingShare struct {
	vfs.Share
	onReadName func()
}

func (s portNamingShare) Name() string {
	s.onReadName()
	return s.Share.Name()
}

func TestPortShareRegistrationSnapshot(t *testing.T) {
	backend, err := vfs.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	original := vfs.NewDiskShare("share", backend)
	other := vfs.NewDiskShare("other", backend)
	registrations := make([]vfs.Share, 2)
	registrations[0] = portNamingShare{vfs.NewDiskShare("first", backend), func() { registrations[1] = other }}
	registrations[1] = original
	srv, err := New(WithShares(registrations...))
	if err != nil {
		t.Fatal(err)
	}
	if registrations[1] != other || srv.shareByName["share"] != original || srv.shareByName["other"] != nil {
		t.Fatal("the share map did not preserve the original registrations")
	}
	ctx := context.Background()
	pipe, err := srv.shareByName["IPC$"].Backend().Open(ctx, vfs.OpenOptions{Path: "srvsvc"})
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close(ctx)
	request := make([]byte, 24)
	request[0], request[3], request[4], request[8], request[22] = 5, 3, 0x10, 24, 15
	want := vfs.SrvsvcHandler([][2]string{{"IPC$", "Remote IPC"}, {"first", ""}, {"share", ""}})(request)
	got := pipe.(vfs.PipeProcessor).ProcessPipe(ctx, request)
	if !bytes.Equal(got, want) {
		t.Fatalf("SRVSVC response = %x, want %x", got, want)
	}
}

func TestPortShareRegistration(t *testing.T) {
	client, peer := newPipeConns()
	defer client.Close()
	if peer != nil {
		serveRegisteredShares(t, peer)
	}
	session, exchange := registeredShareExchange(t, client)

	type mountedFile struct {
		tree uint32
		id   [16]byte
		want string
	}
	var opened []mountedFile
	for _, test := range []struct{ name, marker string }{
		{"docs", "2"}, {"Docs", "1"}, {"DOCS", ""}, {"Café", "3"},
		{"Cafe\u0301", "4"}, {"CAFÉ", ""}, {"ipc$", "5"}, {"IPC$", "6"}, {"docs", "2"},
	} {
		request := buildTreeConnect(session, `\\server\`+test.name)
		if test.marker == "" {
			exchange(request, wire.StatusBadNetworkName)
			continue
		}
		h, _ := exchange(request, wire.StatusSuccess)
		if h.TreeId != uint32(len(opened)) {
			t.Fatalf("tree ID %d after %d successful mounts", h.TreeId, len(opened))
		}
		_, reply := exchange(buildCreate(session, h.TreeId, "marker", wire.FileOpen), wire.StatusSuccess)
		opened = append(opened, mountedFile{h.TreeId, [16]byte(reply[128:144]), test.marker})
	}

	// Keep every tree and file open and read them in reverse registration order.
	for i := len(opened) - 1; i >= 0; i-- {
		f := opened[i]
		_, reply := exchange(buildRead(session, f.tree, f.id, 0, 1), wire.StatusSuccess)
		if len(reply) < 80 || binary.LittleEndian.Uint32(reply[68:]) != 1 || !bytes.Equal(reply[80:], []byte(f.want)) {
			t.Fatalf("tree %d did not read marker %s", f.tree, f.want)
		}
		exchange(buildClose(session, f.tree, f.id), wire.StatusSuccess)
		h := wire.NewHeader(wire.CmdTreeDisconnect)
		h.SessionId, h.TreeId, h.Credit = session, f.tree, 1
		exchange(append(h.Append(nil), 4, 0, 0, 0), wire.StatusSuccess)
	}
}

func TestPortShareRegistrationOrder(t *testing.T) {
	names := [2][3]string{{"zeta", "docs", "Docs"}, {"alpha", "Docs", "docs"}}
	for _, test := range []struct {
		name, endpoint string
		order          [2]int
		markers        string
	}{
		{"forward", os.Getenv("SMB_SHARE_REGISTRATION_FORWARD"), [2]int{0, 1}, "54"},
		{"reversed", os.Getenv("SMB_SHARE_REGISTRATION_REVERSED"), [2]int{1, 0}, "12"},
	} {
		t.Run(test.name, func(t *testing.T) {
			entries := [][2]string{{"IPC$", "Remote IPC"}}
			var batches [][]vfs.Share
			for _, batch := range test.order {
				var shares []vfs.Share
				for i, name := range names[batch] {
					entries = append(entries, [2]string{name, ""})
					if test.endpoint == "" {
						shares = append(shares, registeredDiskShare(t, name, i+batch*len(names[batch])))
					}
				}
				batches = append(batches, shares)
			}
			endpoint := test.endpoint
			if endpoint == "" {
				endpoint = listenForShareRegistration(t, batches)
			}
			client, err := net.DialTimeout("tcp", endpoint, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session, exchange := registeredShareExchange(t, client)
			open := func(share, path string) (uint32, [16]byte) {
				t.Helper()
				tree, _ := exchange(buildTreeConnect(session, `\\server\`+share), wire.StatusSuccess)
				_, reply := exchange(buildCreate(session, tree.TreeId, path, wire.FileOpen), wire.StatusSuccess)
				return tree.TreeId, [16]byte(reply[128:144])
			}
			for i, name := range []string{"docs", "Docs"} {
				tree, id := open(name, "marker")
				_, reply := exchange(buildRead(session, tree, id, 0, 1), wire.StatusSuccess)
				if len(reply) != 81 || binary.LittleEndian.Uint32(reply[68:]) != 1 || reply[80] != test.markers[i] {
					t.Fatalf("share %q read %x, want marker %c", name, reply[wire.HeaderSize:], test.markers[i])
				}
				exchange(buildClose(session, tree, id), wire.StatusSuccess)
			}
			tree, id := open("IPC$", "srvsvc")
			request := make([]byte, 24)
			request[0], request[3], request[4], request[8], request[22] = 5, 3, 0x10, 24, 15
			exchange(buildWrite(session, tree, id, 0, request), wire.StatusSuccess)
			_, reply := exchange(buildRead(session, tree, id, 0, 4096), wire.StatusSuccess)
			want := vfs.SrvsvcHandler(entries)(request)
			wantReply := wire.ReadResponseAppend(make([]byte, wire.HeaderSize), want)
			if !bytes.Equal(reply[wire.HeaderSize:], wantReply[wire.HeaderSize:]) {
				t.Fatalf("SRVSVC enumeration for %q = %x, want %x", entries, reply[wire.HeaderSize:], wantReply[wire.HeaderSize:])
			}
			exchange(buildClose(session, tree, id), wire.StatusSuccess)
			t.Logf("docs read %c, Docs read %c, SRVSVC enumerated %q", test.markers[0], test.markers[1], entries)
		})
	}
}

func listenForShareRegistration(t *testing.T, batches [][]vfs.Share) string {
	t.Helper()
	listening := make(chan string, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Key == "addr" {
				listening <- attr.Value.String()
			}
			return attr
		},
	}))
	opts := []Option{WithAddr("127.0.0.1:0"), WithLogger(logger)}
	for _, batch := range batches {
		opts = append(opts, WithShares(batch...))
	}
	srv, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe(ctx) }()
	select {
	case endpoint := <-listening:
		t.Cleanup(func() {
			stop()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(5 * time.Second):
				t.Error("share registration listener did not stop")
			}
		})
		return endpoint
	case err := <-done:
		t.Fatalf("share registration listener exited: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("share registration listener did not start")
	}
	return ""
}

func registeredShareExchange(t *testing.T, client net.Conn) (uint64, func([]byte, uint32) (wire.Header, []byte)) {
	t.Helper()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	session := sessionSetup(t, fc)
	messageID := uint64(2)
	return session, func(request []byte, wantStatus uint32) (wire.Header, []byte) {
		t.Helper()
		binary.LittleEndian.PutUint64(request[24:], messageID)
		mustWrite(t, fc, request)
		h, reply := readReply(t, fc)
		if h.Command != binary.LittleEndian.Uint16(request[12:]) || h.MessageId != messageID || h.Status != wantStatus {
			t.Fatalf("message %d: got %+v, expected status %#x", messageID, h, wantStatus)
		}
		messageID++
		return h, reply
	}
}

func serveRegisteredShares(t *testing.T, peer net.Conn) {
	t.Helper()
	var shares []vfs.Share
	for i, name := range []string{"docs", "Docs", "docs", "Café", "Cafe\u0301", "ipc$", "IPC$"} {
		shares = append(shares, registeredDiskShare(t, name, i))
	}
	srv, err := New(WithShares(shares...), WithLogger(discardLogger()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serveOn(srv, peer))
}

func registeredDiskShare(t *testing.T, name string, marker int) vfs.Share {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "marker"), []byte(strconv.Itoa(marker)), 0600); err != nil {
		t.Fatal(err)
	}
	backend, err := vfs.NewLocalBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	return vfs.NewDiskShare(name, backend)
}
