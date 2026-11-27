// Build inside smb/server in the pinned Go server checkout.
package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/vfs"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

const lifecycleWatchdog = 10 * time.Second

func TestPortLifecycleComparison(t *testing.T) {
	managed := os.Getenv("SMB_LIFECYCLE_MANAGED_HOST")
	if managed == "" {
		t.Skip("run via tests/performance/run-lifecycle.sh")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hosts := [2]*lifecycleHost{
		newLifecycleHost(t, "Go", self, "-test.run=^TestPortLifecycleHost$"),
		newLifecycleHost(t, "C#", "dotnet", managed),
	}
	for round := 0; round < 4; round++ {
		for _, host := range hosts {
			runLifecycleBatch(t, work, host, round, nil)
		}
	}
	t.Log("server | trial | teardown | stage | heap B | heap delta B | RSS KiB | RSS delta KiB | sockets | socket delta | share fds")
	var baselines [2]lifecycleSnapshot
	for i, host := range hosts {
		baselines[i] = host.snapshot(t)
		baselines[i].sockets, _ = host.descriptors(t, "")
		baselines[i].report(t, host.name, 0, "", "warm baseline", baselines[i])
	}
	for round := 0; round < 4; round++ {
		for i := range hosts {
			index := (round + i) % len(hosts)
			runLifecycleBatch(t, work, hosts[index], round, &baselines[index])
		}
	}
}

func runLifecycleBatch(t *testing.T, work string, host *lifecycleHost, round int, baseline *lifecycleSnapshot) {
	t.Helper()
	root, err := os.MkdirTemp(work, "share-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	for i := 0; i < 4; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("upload-%d.bin", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 8; i++ {
		if err := os.Mkdir(filepath.Join(root, fmt.Sprintf("watch-%d", i)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	baseSockets, baseHandles := host.descriptors(t, root)
	if baseHandles != 0 || (baseline != nil && baseSockets != baseline.sockets) {
		t.Fatalf("%s: unexpected descriptors before start: sockets=%d share=%d", host.name, baseSockets, baseHandles)
	}
	endpoint := host.command(t, "start "+root)
	address, err := net.ResolveTCPAddr("tcp4", endpoint)
	if err != nil || address == nil || !address.IP.IsLoopback() || address.Port == 0 {
		t.Fatalf("%s returned invalid loopback endpoint %q: %v", host.name, endpoint, err)
	}

	var peers [16]*lifecyclePeer
	managed := host.name == "C#"
	defer func() {
		for _, peer := range peers {
			if peer != nil {
				peer.Close()
			}
		}
	}()
	for i := range peers {
		conn, err := net.DialTimeout("tcp4", address.String(), lifecycleWatchdog)
		if err != nil {
			t.Fatal(err)
		}
		peer := &lifecyclePeer{Conn: conn, frame: transport.NewFramedConn(conn)}
		peers[i] = peer
		if err := peer.SetDeadline(time.Now().Add(lifecycleWatchdog)); err != nil {
			t.Fatal(err)
		}
		peer.mount(t)
		// Keep the first four trees idle. Get all eight watches ready before splitting writes.
		if i >= 8 {
			peer.open(t, fmt.Sprintf("watch-%d", i-8), true)
			peer.notify(t, 4, managed)
		}
	}
	var writes [4][]byte
	payload := make([]byte, 96*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	for i, peer := range peers[4:8] {
		peer.open(t, fmt.Sprintf("upload-%d.bin", i), false)
		writes[i] = buildWrite(peer.session, peer.tree, peer.file, 0, payload)
		binary.LittleEndian.PutUint16(writes[i][6:8], 2) // 96 KiB uses two credits.
	}
	const prefix = 1024
	for i, peer := range peers[4:8] {
		opening := make([]byte, transport.HeaderLen+prefix)
		binary.BigEndian.PutUint32(opening, uint32(len(writes[i])))
		copy(opening[transport.HeaderLen:], writes[i][:prefix])
		writeLifecycleChunk(t, peer, opening)
	}
	order := "disconnect first"
	if round%2 != 0 {
		order = "shutdown first"
	}
	type measurement struct {
		stage string
		lifecycleSnapshot
	}
	var measurements []measurement
	sample := func(stage string, sockets, handles int) {
		t.Helper()
		gotSockets, gotHandles := host.awaitDescriptors(t, root, baseSockets+sockets, handles)
		if baseline != nil {
			current := host.snapshot(t)
			current.sockets, current.shareFDs = gotSockets, gotHandles
			measurements = append(measurements, measurement{stage, current})
		}
	}
	sample("loaded", 17, 12)
	for i, peer := range peers[4:8] {
		writeLifecycleChunk(t, peer, writes[i][prefix:])
	}
	for i, peer := range peers[4:8] {
		_, response := peer.expect(t, wire.CmdWrite, 4, wire.StatusSuccess)
		if len(response) < 72 || binary.LittleEndian.Uint32(response[68:72]) != uint32(len(payload)) {
			t.Fatalf("%s: incomplete write acknowledgement for writer %d", host.name, i)
		}
		data, err := os.ReadFile(filepath.Join(root, fmt.Sprintf("upload-%d.bin", i)))
		if err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("%s: writer %d stored %d bytes or unexpected contents: %v", host.name, i, len(data), err)
		}
	}
	const created = "created.txt"
	for i := range peers[8:] {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("watch-%d", i), created), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, peer := range peers[8:] {
		h, response := peer.expect(t, wire.CmdChangeNotify, 4, wire.StatusSuccess)
		name := wire.UTF16ToBytes(created)
		body := response[wire.HeaderSize:]
		if peer.standardNotify {
			unpadded := 12 + len(name)
			padded := (unpadded + 3) &^ 3
			if h.Credit != 0 || len(body) != 8+padded || binary.LittleEndian.Uint16(body) != 9 ||
				binary.LittleEndian.Uint16(body[2:]) != wire.HeaderSize+8 ||
				binary.LittleEndian.Uint32(body[4:]) != uint32(padded) ||
				!bytes.Equal(body[8+unpadded:], make([]byte, padded-unpadded)) {
				t.Fatalf("%s: unexpected change notification response: body=%x", host.name, body)
			}
			body = body[8 : 8+unpadded]
		}
		if h.AsyncId != peer.asyncID || len(body) != 12+len(name) ||
			binary.LittleEndian.Uint32(body[0:4]) != 0 || binary.LittleEndian.Uint32(body[4:8]) != 1 ||
			binary.LittleEndian.Uint32(body[8:12]) != uint32(len(name)) || !bytes.Equal(body[12:], name) {
			t.Fatalf("%s: unexpected change notification: id=%d body=%x", host.name, h.AsyncId, body)
		}
		peer.notify(t, 5, managed)
	}

	if round%2 == 0 {
		for _, peer := range peers {
			peer.Close()
		}
		sample("clients closed", 1, 0)
	}
	if response := host.command(t, "stop"); response != "stopped" {
		t.Fatalf("%s: unexpected stop response %q", host.name, response)
	}
	if round%2 != 0 {
		for _, peer := range peers {
			h, response := readLifecycleReply(t, peer.frame)
			if response != nil {
				// A pending watch may deliver its cancellation just before the socket closes.
				if peer.asyncID == 0 || h.Command != wire.CmdChangeNotify || h.Status != wire.StatusCancelled ||
					h.MessageId != 5 || h.AsyncId != peer.asyncID {
					t.Fatalf("%s: unexpected shutdown reply %+v", host.name, h)
				}
				if _, response = readLifecycleReply(t, peer.frame); response != nil {
					t.Fatalf("%s: expected EOF after watch cancellation", host.name)
				}
			}
		}
	}
	sample("server stopped", 0, 0)
	for _, current := range measurements {
		current.report(t, host.name, round+1, order, current.stage, *baseline)
	}
}

type lifecyclePeer struct {
	net.Conn
	frame          *transport.FramedConn
	session        uint64
	tree           uint32
	file           [16]byte
	asyncID        uint64
	standardNotify bool
}

func (p *lifecyclePeer) mount(t *testing.T) {
	t.Helper()
	neg := wire.NewHeader(wire.CmdNegotiate)
	neg.Credit = 1
	body := make([]byte, 38)
	binary.LittleEndian.PutUint16(body[0:2], 36)
	binary.LittleEndian.PutUint16(body[2:4], 1)
	binary.LittleEndian.PutUint16(body[4:6], wire.SigningEnabled)
	binary.LittleEndian.PutUint32(body[8:12], wire.CapLargeMTU)
	binary.LittleEndian.PutUint16(body[36:38], wire.DialectSMB302)
	mustWrite(t, p.frame, append(neg.Append(nil), body...))
	_, response := p.expect(t, wire.CmdNegotiate, 0, wire.StatusSuccess)
	if len(response) < 70 || binary.LittleEndian.Uint16(response[68:70]) != wire.DialectSMB302 {
		t.Fatal("expected SMB 3.0.2")
	}
	h, _ := p.request(t, buildSessionSetup(nil), wire.CmdSessionSetup, 1, wire.StatusSuccess)
	p.session = h.SessionId
	h, _ = p.request(t, buildTreeConnect(p.session, `\\server\share`), wire.CmdTreeConnect, 2, wire.StatusSuccess)
	p.tree = h.TreeId
}

func (p *lifecyclePeer) open(t *testing.T, path string, directory bool) {
	t.Helper()
	request := buildCreate(p.session, p.tree, path, wire.FileOpen)
	access, options := uint32(2), uint32(0x40) // FILE_WRITE_DATA, FILE_NON_DIRECTORY_FILE
	if directory {
		access, options = 1, wire.FileDirectoryFile // FILE_LIST_DIRECTORY
	}
	binary.LittleEndian.PutUint32(request[88:92], access)
	binary.LittleEndian.PutUint32(request[96:100], 7) // Share read, write and delete.
	binary.LittleEndian.PutUint32(request[104:108], options)
	_, response := p.request(t, request, wire.CmdCreate, 3, wire.StatusSuccess)
	if len(response) < 144 {
		t.Fatal("missing SMB file ID")
	}
	copy(p.file[:], response[128:144])
}

func (p *lifecyclePeer) notify(t *testing.T, messageID uint64, managed bool) {
	t.Helper()
	request := buildChangeNotify(p.session, p.tree, p.file, FileNotifyChangeFileName)
	h, response := p.request(t, request, wire.CmdChangeNotify, messageID, wire.StatusPending)
	// The runner can replay historical managed revisions as well as the current server.
	standard := managed && len(response) > wire.HeaderSize
	var credit uint16
	if standard {
		credit = 1
		if !bytes.Equal(response[wire.HeaderSize:], []byte{9, 0, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("invalid interim error body %x", response[wire.HeaderSize:])
		}
	}
	if p.asyncID != 0 && standard != p.standardNotify {
		t.Fatal("interim reply format changed after rearming the watch")
	}
	if h.AsyncId == 0 || h.AsyncId == p.asyncID || h.Credit != credit {
		t.Fatalf("invalid interim reply %+v", h)
	}
	p.asyncID = h.AsyncId
	p.standardNotify = standard
}

func (p *lifecyclePeer) request(t *testing.T, packet []byte, command uint16, id uint64, status uint32) (wire.Header, []byte) {
	t.Helper()
	binary.LittleEndian.PutUint16(packet[6:8], 1)
	binary.LittleEndian.PutUint64(packet[24:32], id)
	mustWrite(t, p.frame, packet)
	return p.expect(t, command, id, status)
}

func (p *lifecyclePeer) expect(t *testing.T, command uint16, id uint64, status uint32) (wire.Header, []byte) {
	t.Helper()
	h, response := readReply(t, p.frame)
	if !h.IsResponse() || h.Command != command || h.MessageId != id || h.Status != status {
		t.Fatalf("expected command=0x%x id=%d status=0x%x, got %+v", command, id, status, h)
	}
	return h, response
}

func readLifecycleReply(t *testing.T, frame *transport.FramedConn) (wire.Header, []byte) {
	t.Helper()
	var h wire.Header
	response, err := frame.ReadMessage()
	if errors.Is(err, io.EOF) {
		return h, nil
	}
	if err != nil {
		t.Fatalf("read during server shutdown: %v", err)
	}
	if err := h.Parse(response); err != nil {
		t.Fatal(err)
	}
	return h, response
}

func writeLifecycleChunk(t *testing.T, conn net.Conn, chunk []byte) {
	t.Helper()
	if n, err := conn.Write(chunk); err != nil || n != len(chunk) {
		t.Fatalf("sent %d of %d bytes: %v", n, len(chunk), err)
	}
}

type lifecycleHost struct {
	name   string
	pid    int
	input  io.Writer
	output *bufio.Scanner
}

func newLifecycleHost(t *testing.T, name, program string, args ...string) *lifecycleHost {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("%s host exit: %v", name, err)
		}
	})
	return &lifecycleHost{name, cmd.Process.Pid, input, bufio.NewScanner(output)}
}

func (h *lifecycleHost) command(t *testing.T, command string) string {
	t.Helper()
	if _, err := fmt.Fprintln(h.input, command); err != nil {
		t.Fatalf("%s: %s: %v", h.name, command, err)
	}
	if !h.output.Scan() {
		t.Fatalf("%s: no reply to %s: %v", h.name, command, h.output.Err())
	}
	return h.output.Text()
}

func (h *lifecycleHost) descriptors(t *testing.T, root string) (sockets, shareFDs int) {
	t.Helper()
	fdDir := fmt.Sprintf("/proc/%d/fd", h.pid)
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue // Closed during enumeration.
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(target, "socket:[") {
			sockets++
		}
		if root != "" && (target == root || strings.HasPrefix(target, root+"/")) {
			shareFDs++
		}
	}
	return sockets, shareFDs
}

func (h *lifecycleHost) awaitDescriptors(t *testing.T, root string, wantSockets, wantShareFDs int) (int, int) {
	t.Helper()
	deadline := time.Now().Add(lifecycleWatchdog)
	for {
		sockets, shareFDs := h.descriptors(t, root)
		if sockets == wantSockets && shareFDs == wantShareFDs {
			return sockets, shareFDs
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: sockets %d (want %d), share fds %d (want %d)", h.name, sockets, wantSockets, shareFDs, wantShareFDs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type lifecycleSnapshot struct {
	heapBytes int64
	rssKiB    int64
	sockets   int
	shareFDs  int
}

func (h *lifecycleHost) snapshot(t *testing.T) lifecycleSnapshot {
	t.Helper()
	heap, err := strconv.ParseInt(h.command(t, "collect"), 10, 64)
	if err != nil {
		t.Fatalf("%s: read heap measurement: %v", h.name, err)
	}
	stats, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", h.pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(stats), "\n") {
		if value, ok := strings.CutPrefix(line, "Rss:"); ok {
			fields := strings.Fields(value)
			if len(fields) == 2 && fields[1] == "kB" {
				if rss, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					return lifecycleSnapshot{heapBytes: heap, rssKiB: rss}
				}
			}
			break
		}
	}
	t.Fatalf("%s: missing Rss in smaps_rollup", h.name)
	return lifecycleSnapshot{}
}

func (s lifecycleSnapshot) report(t *testing.T, name string, round int, order, stage string, base lifecycleSnapshot) {
	t.Helper()
	t.Logf("%s | %d | %s | %s | %d | %+d | %d | %+d | %d | %+d | %d", name, round, order, stage,
		s.heapBytes, s.heapBytes-base.heapBytes, s.rssKiB, s.rssKiB-base.rssKiB, s.sockets, s.sockets-base.sockets, s.shareFDs)
}

// TestPortLifecycleHost serves the same disposable local share as the managed fixture.
// Its standard input and output are a private control pipe to the driver.
func TestPortLifecycleHost(t *testing.T) {
	if os.Getenv("SMB_LIFECYCLE_MANAGED_HOST") == "" {
		t.Skip("run via tests/performance/run-lifecycle.sh")
	}
	ctx, cancel := context.WithCancel(t.Context())
	var stop context.CancelFunc
	var serving chan error
	defer cancel()
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		line := input.Text()
		root, start := strings.CutPrefix(line, "start ")
		switch {
		case start && serving == nil:
			backend, err := vfs.NewLocalBackend(root)
			if err != nil {
				t.Fatal(err)
			}
			logger := lifecycleListenerLog{discardLogger().Handler(), make(chan string, 1)}
			server, err := New(WithAddr("127.0.0.1:0"), WithShares(vfs.NewDiskShare("share", backend)), WithLogger(slog.New(logger)))
			if err != nil {
				t.Fatal(err)
			}
			var serverContext context.Context
			serverContext, stop = context.WithCancel(ctx)
			serving = make(chan error, 1)
			go func(result chan<- error) { result <- server.ListenAndServe(serverContext) }(serving)
			select {
			case address := <-logger.address:
				fmt.Println(address)
			case err := <-serving:
				t.Fatalf("listen: %v", err)
			}
		case line == "collect":
			runtime.GC()
			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			fmt.Println(mem.HeapAlloc)
		case line == "stop" && serving != nil:
			stop()
			if err := <-serving; err != nil {
				t.Fatal(err)
			}
			serving = nil
			fmt.Println("stopped")
		default:
			t.Fatalf("unexpected lifecycle host command %q", line)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
	if serving != nil {
		stop()
		if err := <-serving; err != nil {
			t.Fatal(err)
		}
	}
}

type lifecycleListenerLog struct {
	slog.Handler
	address chan string
}

func (l lifecycleListenerLog) Handle(_ context.Context, record slog.Record) error {
	if record.Message == "smb server listening" {
		record.Attrs(func(attr slog.Attr) bool {
			if attr.Key == "addr" {
				l.address <- attr.Value.String()
				return false
			}
			return true
		})
	}
	return nil
}
