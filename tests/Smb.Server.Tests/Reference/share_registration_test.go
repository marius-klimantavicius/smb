package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

type portNamingShare struct {
	vfs.Share
	readName func() string
}

func (s portNamingShare) Name() string {
	return s.readName()
}

func TestPortShareRegistrationSnapshot(t *testing.T) {
	backend, err := vfs.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	original := vfs.NewDiskShare("share", backend)
	other := vfs.NewDiskShare("other", backend)
	registrations := make([]vfs.Share, 2)
	registrations[0] = portNamingShare{vfs.NewDiskShare("first", backend), func() string {
		registrations[1] = other
		return "first"
	}}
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

func TestPortShareNameGetters(t *testing.T) {
	for _, ipcName := range []string{"ipc$", "IPC$"} {
		t.Run(ipcName, func(t *testing.T) {
			var reads []string
			register := func(lookup, listed string, marker int) vfs.Share {
				count := 0
				return portNamingShare{registeredDiskShare(t, lookup, marker), func() string {
					reads = append(reads, lookup)
					count++
					if count == 1 {
						return lookup
					}
					return listed
				}}
			}
			endpoint := listenOnLoopback(t, WithShares(
				register("lookup-a", "listed-a", 0),
				register(ipcName, "ipc$", 1),
				register("lookup-b", "listed-b", 2),
			))
			lookup := []string{"lookup-a", ipcName, "lookup-b"}
			wantReads := slices.Clone(lookup)
			useDefault := ipcName == "ipc$"
			if useDefault {
				wantReads = append(wantReads, lookup...)
			}
			checkReads := func() {
				t.Helper()
				if !slices.Equal(reads, wantReads) {
					t.Fatalf("Name reads = %q, want %q", reads, wantReads)
				}
			}
			checkReads()

			client, err := net.DialTimeout("tcp", endpoint, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session, exchange := registeredShareExchange(t, client)
			mount := func(name string, status uint32) uint32 {
				t.Helper()
				h, _ := exchange(buildTreeConnect(session, `\\server\`+name), status)
				return h.TreeId
			}
			open := func(tree uint32, path string) [16]byte {
				t.Helper()
				_, reply := exchange(buildCreate(session, tree, path, wire.FileOpen), wire.StatusSuccess)
				return [16]byte(reply[128:144])
			}
			for i, name := range lookup {
				tree := mount(name, wire.StatusSuccess)
				id := open(tree, "marker")
				_, reply := exchange(buildRead(session, tree, id, 0, 1), wire.StatusSuccess)
				if !bytes.Equal(reply[80:], []byte(strconv.Itoa(i))) {
					t.Fatalf("share %q read %q, want marker %d", name, reply[80:], i)
				}
				exchange(buildClose(session, tree, id), wire.StatusSuccess)
			}
			mount("listed-a", wire.StatusBadNetworkName)
			mount("listed-b", wire.StatusBadNetworkName)
			tree := mount("IPC$", wire.StatusSuccess)
			if useDefault {
				id := open(tree, "srvsvc")
				request := make([]byte, 24)
				request[0], request[3], request[4], request[8], request[22] = 5, 3, 0x10, 24, 15
				exchange(buildWrite(session, tree, id, 0, request), wire.StatusSuccess)
				_, reply := exchange(buildRead(session, tree, id, 0, 4096), wire.StatusSuccess)
				want := vfs.SrvsvcHandler([][2]string{
					{"IPC$", "Remote IPC"}, {"listed-a", ""}, {"ipc$", ""}, {"listed-b", ""},
				})(request)
				if !bytes.Equal(reply[80:], want) {
					t.Fatalf("SRVSVC enumeration = %x, want %x", reply[80:], want)
				}
				exchange(buildClose(session, tree, id), wire.StatusSuccess)
			} else {
				exchange(buildCreate(session, tree, "srvsvc", wire.FileOpen), wire.StatusObjectNameNotFound)
				mount("ipc$", wire.StatusBadNetworkName)
			}
			checkReads()
		})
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
			var options []Option
			for _, batch := range test.order {
				var shares []vfs.Share
				for i, name := range names[batch] {
					entries = append(entries, [2]string{name, ""})
					if test.endpoint == "" {
						shares = append(shares, registeredDiskShare(t, name, i+batch*len(names[batch])))
					}
				}
				options = append(options, WithShares(shares...))
			}
			endpoint := test.endpoint
			if endpoint == "" {
				endpoint = listenOnLoopback(t, options...)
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
			if test.endpoint != "" {
				want = managedSrvsvcEnumeration(want)
			}
			wantReply := wire.ReadResponseAppend(make([]byte, wire.HeaderSize), want)
			if !bytes.Equal(reply[wire.HeaderSize:], wantReply[wire.HeaderSize:]) {
				t.Fatalf("SRVSVC enumeration for %q = %x, want %x", entries, reply[wire.HeaderSize:], wantReply[wire.HeaderSize:])
			}
			exchange(buildClose(session, tree, id), wire.StatusSuccess)
			t.Logf("docs read %c, Docs read %c, SRVSVC enumerated %q", test.markers[0], test.markers[1], entries)
		})
	}
}

// These paired fixtures use non-empty BMP listings with the built-in IPC$ first.
// Move the records into the declared container and append the two missing trailer fields.
func managedSrvsvcEnumeration(pinned []byte) []byte {
	reply := make([]byte, len(pinned))
	copy(reply[:36], pinned[:36])
	copy(reply[36:], pinned[44:])
	binary.LittleEndian.PutUint32(reply[52:], 0x80000003)
	return reply
}

func TestPortUnicodeDiskShareMount(t *testing.T) {
	const bmp = "Café-漢"
	const supplementary = bmp + "😀"
	const replacement = bmp + "\uFFFD\uFFFD"
	for i, test := range []struct {
		label, registered, endpoint string
		mounts                      []string
		status                      uint32
	}{
		{"BMP", bmp, os.Getenv("SMB_UNICODE_SHARE_BMP"), []string{bmp}, wire.StatusSuccess},
		{"supplementary", supplementary, os.Getenv("SMB_UNICODE_SHARE_SUPPLEMENTARY"), []string{supplementary}, wire.StatusBadNetworkName},
		{"replacement", replacement, os.Getenv("SMB_UNICODE_SHARE_REPLACEMENT"), []string{supplementary, replacement}, wire.StatusSuccess},
	} {
		t.Run(test.label, func(t *testing.T) {
			const domain, user, password = "WORKGROUP", "alice", "secret"
			const dialect = 0x0302
			endpoint := test.endpoint
			if endpoint == "" {
				creds := ntlmssp.NewMemoryCredentials()
				creds.Add(domain, user, password)
				endpoint = listenOnLoopback(t, WithShares(registeredDiskShare(t, test.registered, i)),
					WithAuth(ntlmssp.NewServer(creds, "FILESRV")), WithDialect(dialect))
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var tcp net.Dialer
			conn, err := tcp.DialContext(ctx, "tcp", endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			dialer := smb2.Dialer{
				Initiator:  &smb2.NTLMInitiator{Domain: domain, User: user, Password: password},
				Negotiator: smb2.Negotiator{SpecifiedDialect: dialect, RequireMessageSigning: true},
			}
			session, err := dialer.DialContext(ctx, conn)
			if err != nil {
				t.Fatal(err)
			}
			session = session.WithContext(ctx)
			for _, name := range test.mounts {
				for _, path := range []string{name, `\\127.0.0.1\` + name} {
					share, err := session.Mount(path)
					status := wire.StatusSuccess
					if err != nil {
						var response *smb2.ResponseError
						if !errors.As(err, &response) {
							t.Fatalf("mount %q: %v", path, err)
						}
						status = response.Code
					}
					wantStatus := test.status
					if test.endpoint != "" {
						wantStatus = wire.StatusBadNetworkName
						if name == test.registered {
							wantStatus = wire.StatusSuccess
						}
					}
					if status != wantStatus {
						t.Fatalf("mount %q: TREE_CONNECT 0x%08X, want 0x%08X", path, status, wantStatus)
					}
					if status == wire.StatusSuccess {
						share = share.WithContext(ctx)
						marker, err := share.ReadFile("marker")
						if err != nil || string(marker) != strconv.Itoa(i) {
							t.Fatalf("mount %q read marker %q: %v", path, marker, err)
						}
						if test.endpoint != "" && name == supplementary {
							verifyUnicodeFiles(t, share)
						}
						if err := share.Umount(); err != nil {
							t.Fatal(err)
						}
					}
					t.Logf("registered %q, mount %q: TREE_CONNECT 0x%08X", test.registered, path, status)
				}
			}
		})
	}
}

func verifyUnicodeFiles(t *testing.T, share *smb2.Share) {
	t.Helper()
	names := []string{"data-𐀀😀.txt", "data-��😀.txt"}
	for i, name := range names {
		if err := share.WriteFile(name, []byte{byte(i + 1)}, 0600); err != nil {
			t.Fatalf("write %q: %v", name, err)
		}
	}
	entries, err := share.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		if !slices.ContainsFunc(entries, func(entry os.FileInfo) bool { return entry.Name() == name }) {
			t.Fatalf("missing original name %q in directory listing %v", name, entries)
		}
		data, err := share.ReadFile(name)
		if err != nil || !bytes.Equal(data, []byte{byte(i + 1)}) {
			t.Fatalf("read %q: %x, %v", name, data, err)
		}
		if err := share.Remove(name); err != nil {
			t.Fatalf("remove %q: %v", name, err)
		}
	}
}

func listenOnLoopback(t *testing.T, options ...Option) string {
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
	opts := append([]Option{WithAddr("127.0.0.1:0"), WithLogger(logger)}, options...)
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
				t.Error("loopback listener did not stop")
			}
		})
		return endpoint
	case err := <-done:
		t.Fatalf("loopback listener exited: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("loopback listener did not start")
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
