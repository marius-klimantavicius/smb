// Run alongside generate-read-file.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestFileCloseDuringRead(t *testing.T) {
	for _, test := range []struct {
		name        string
		closeStatus erref.NtStatus
		readStatus  erref.NtStatus
	}{
		{name: "delayed read succeeds"},
		{name: "delayed read fails", readStatus: erref.STATUS_INVALID_HANDLE},
		{name: "denied close and retry", closeStatus: erref.STATUS_ACCESS_DENIED},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, err := os.CreateTemp(t.TempDir(), "remote-*.bin")
			check(err)
			defer fixture.Close()
			_, err = fixture.Write([]byte{10, 20, 30, 40, 50})
			check(err)

			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			deadline := time.Now().Add(5 * time.Second)
			check(client.SetDeadline(deadline))
			check(server.SetDeadline(deadline))
			openedID := make(chan *w.FileId, 1)
			peerResult := make(chan interface{}, 1)
			go func() {
				defer func() { peerResult <- recover() }()
				handshake(server)
				openedID <- serveOpen(server)
			}()

			dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
				Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			opened, err := share.Open(file)
			check(err)
			if err := <-peerResult; err != nil {
				t.Fatalf("peer during open: %v", err)
			}
			id := <-openedID
			_, err = opened.Seek(1, io.SeekStart)
			check(err)

			type readResult struct {
				count int
				err   error
			}
			buffer := make([]byte, 2)
			beginRead := func() <-chan readResult {
				done := make(chan readResult, 1)
				go func() {
					n, err := opened.Read(buffer)
					done <- readResult{n, err}
				}()
				return done
			}
			closeWhileReadHeld := func(status erref.NtStatus) error {
				closed := make(chan error, 1)
				go func() { closed <- opened.Close() }()
				serveCloseHandle(server, id, status)
				return <-closed
			}
			done := beginRead()
			held := receiveFileCloseRead(server, 1, *id)
			err = closeWhileReadHeld(test.closeStatus)
			if test.closeStatus == 0 {
				check(err)
			} else if cause := closeCause(t, err); cause != os.ErrPermission {
				t.Fatalf("expected permission denied, got %v", cause)
			}
			position := int64(3)
			if test.readStatus == 0 {
				replyFileCloseRead(server, held, fixture, 1)
				result := <-done
				if result.count != 2 || result.err != nil || !bytes.Equal(buffer, []byte{20, 30}) {
					t.Fatalf("delayed READ = %d, %v with buffer %v", result.count, result.err, buffer)
				}
			} else {
				reply(server, held, 1, test.readStatus, &w.ErrorResponse{})
				result := <-done
				checkFileCloseReadError(t, result.count, result.err)
				position = 1
			}
			checkPosition := func(want int64) {
				if got, err := opened.Seek(0, io.SeekCurrent); got != want || err != nil {
					t.Fatalf("READ position = %d, %v, want %d", got, err, want)
				}
			}
			checkPosition(position)
			done = beginRead()
			if test.closeStatus == 0 {
				request := receiveFileCloseRead(server, uint64(position), w.FileId{})
				reply(server, request, 1, erref.STATUS_INVALID_HANDLE, &w.ErrorResponse{})
				result := <-done
				checkFileCloseReadError(t, result.count, result.err)
				checkPosition(position)
			} else {
				held = receiveFileCloseRead(server, 3, *id)
				check(closeWhileReadHeld(0))
				replyFileCloseRead(server, held, fixture, 3)
				result := <-done
				if result.count != 2 || result.err != nil || !bytes.Equal(buffer, []byte{40, 50}) {
					t.Fatalf("retried READ = %d, %v with buffer %v", result.count, result.err, buffer)
				}
				checkPosition(5)
			}
			unmounted := make(chan error, 1)
			go func() { unmounted <- share.Umount() }()
			reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
			check(<-unmounted)
		})
	}
}

func TestFileCloseBetweenChunks(t *testing.T) {
	const start, chunkSize = 1, 2
	const originalData, writeData = "abcde", "WXYZ"
	for _, test := range []struct {
		name         string
		operation    string
		closeStatus  erref.NtStatus
		wantCount    int
		wantPosition int64
		wantData     string
	}{
		{"read/closed", "read", 0, 0, 1, "bc.."},
		{"read/close-denied", "read", erref.STATUS_ACCESS_DENIED, 4, 5, "bcde"},
		{"write/closed", "write", 0, -1, 0, "aWXde"},
		{"write/close-denied", "write", erref.STATUS_ACCESS_DENIED, 4, 5, "aWXYZ"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, err := os.CreateTemp(t.TempDir(), "remote-*.bin")
			check(err)
			defer fixture.Close()
			_, err = fixture.WriteString(originalData)
			check(err)

			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			deadline := time.Now().Add(5 * time.Second)
			check(client.SetDeadline(deadline))
			check(server.SetDeadline(deadline))
			openedID := make(chan *w.FileId, 1)
			go func() {
				handshakeWithIOLimit(server, chunkSize)
				openedID <- serveOpen(server)
			}()

			dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
				Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			opened, err := share.OpenFile(file, os.O_RDWR, 0)
			check(err)
			id := <-openedID
			_, err = opened.Seek(start, io.SeekStart)
			check(err)

			type ioResult struct {
				count int
				err   error
			}
			result := make(chan ioResult, 1)
			buffer := []byte("....")
			transfer := opened.Read
			if test.operation == "write" {
				transfer = opened.Write
				buffer = []byte(writeData)
			}
			go func() {
				count, err := transfer(buffer)
				result <- ioResult{count, err}
			}()

			nextID, nextStatus := *id, erref.NtStatus(0)
			if test.closeStatus == 0 {
				nextID, nextStatus = w.FileId{}, erref.STATUS_INVALID_HANDLE
			}
			for chunk, offset := range []int64{start, start + chunkSize} {
				requestID, status := *id, erref.NtStatus(0)
				if chunk == 1 {
					requestID, status = nextID, nextStatus
				}
				var packet w.PacketCodec
				var data []byte
				if test.operation == "read" {
					packet = receiveFileCloseRead(server, uint64(offset), requestID)
				} else {
					packet = receive(server, w.SMB2_WRITE)
					write := w.WriteRequestDecoder(packet.Data())
					if write.IsInvalid() || write.Offset() != uint64(offset) || write.Length() != chunkSize ||
						*write.FileId().Decode() != requestID {
						t.Fatalf("expected %d-byte WRITE at %d with file ID %v", chunkSize, offset, requestID)
					}
					data = packet[write.DataOffset():][:write.Length()]
					if want := writeData[chunk*chunkSize:][:chunkSize]; string(data) != want {
						t.Fatalf("WRITE at %d has data %q, want %q", offset, data, want)
					}
				}
				if chunk == 0 {
					// Wait for Close to return before letting the transfer issue its next request.
					closed := make(chan error, 1)
					go func() { closed <- opened.Close() }()
					serveCloseHandle(server, id, test.closeStatus)
					if err := <-closed; test.closeStatus == 0 {
						check(err)
					} else if cause := closeCause(t, err); cause != os.ErrPermission {
						t.Fatalf("expected permission denied, got %v", cause)
					}
				}
				switch {
				case status != 0:
					reply(server, packet, 1, status, &w.ErrorResponse{})
				case test.operation == "read":
					replyFileCloseRead(server, packet, fixture, offset)
				default:
					_, err := fixture.WriteAt(data, offset)
					check(err)
					reply(server, packet, 1, 0, &w.WriteResponse{Count: chunkSize})
				}
			}

			outcome := <-result
			if outcome.count != test.wantCount {
				t.Fatalf("%s returned %d, %v, want count %d", test.operation, outcome.count, outcome.err, test.wantCount)
			}
			if nextStatus == 0 {
				check(outcome.err)
			} else if path, ok := outcome.err.(*os.PathError); !ok || path.Op != test.operation || path.Path != file {
				t.Fatalf("expected %s path error for %s, got %v", test.operation, file, outcome.err)
			} else if cause, ok := path.Err.(*smb.ResponseError); !ok || cause.Code != uint32(nextStatus) {
				t.Fatalf("expected STATUS_INVALID_HANDLE, got %v", path.Err)
			}
			if position, err := opened.Seek(0, io.SeekCurrent); position != test.wantPosition || err != nil {
				t.Fatalf("position = %d, %v, want %d", position, err, test.wantPosition)
			}
			actualData := buffer
			if test.operation == "write" {
				actualData, err = os.ReadFile(fixture.Name())
				check(err)
			}
			if string(actualData) != test.wantData {
				t.Fatalf("data = %q, want %q", actualData, test.wantData)
			}
			t.Logf("second chunk file ID %x:%x at offset %d, count %d, position %d, data %q, error %v",
				nextID.Persistent, nextID.Volatile, start+chunkSize, outcome.count, test.wantPosition, actualData, outcome.err)

			if test.closeStatus != 0 {
				closed := make(chan error, 1)
				go func() { closed <- opened.Close() }()
				serveCloseHandle(server, id, 0)
				check(<-closed)
			}
			unmounted := make(chan error, 1)
			go func() { unmounted <- share.Umount() }()
			reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
			check(<-unmounted)
		})
	}
}

func receiveFileCloseRead(conn net.Conn, offset uint64, id w.FileId) w.PacketCodec {
	packet := receive(conn, w.SMB2_READ)
	read := w.ReadRequestDecoder(packet.Data())
	if read.IsInvalid() || read.Offset() != offset || read.Length() != 2 || read.MinimumCount() != 1 || *read.FileId().Decode() != id {
		panic(fmt.Sprintf("expected 2-byte READ at %d with file ID %v", offset, id))
	}
	return packet
}

func replyFileCloseRead(conn net.Conn, request w.PacketCodec, fixture *os.File, offset int64) {
	data := make([]byte, 2)
	_, err := fixture.ReadAt(data, offset)
	check(err)
	reply(conn, request, 1, 0, &w.ReadResponse{Data: data})
}

func checkFileCloseReadError(t *testing.T, count int, err error) {
	t.Helper()
	if path, ok := err.(*os.PathError); ok && path.Op == "read" && path.Path == file {
		if cause, ok := path.Err.(*smb.ResponseError); ok && cause.Code == uint32(erref.STATUS_INVALID_HANDLE) && count == 0 {
			return
		}
	}
	t.Fatalf("READ = %d, %v, want zero bytes and STATUS_INVALID_HANDLE", count, err)
}

func TestFileClose(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	done := make(chan struct{})
	go func() {
		defer close(done)
		handshake(server)
		serveClose(server, 0)
		serveClose(server, erref.STATUS_ACCESS_DENIED, 0)
		serveWriteFile(server, 0)
		serveWriteFile(server, erref.STATUS_DISK_FULL)
		serveReadFile(server, scenario{credits: 1, replies: []int{eof}})
		serveClose(server)
		reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	}()

	dialer := smb.Dialer{
		MaxCreditBalance: 1,
		Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator:        &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
	}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opened, err := share.WithContext(ctx).Open(file)
	check(err)
	check(opened.Close())
	if cause := closeCause(t, opened.Close()); cause != os.ErrInvalid {
		t.Fatalf("expected invalid argument on repeated close, got %v", cause)
	}
	cancel()
	if cause := closeCause(t, opened.Close()); cause != os.ErrInvalid {
		t.Fatalf("expected invalid argument on repeated close after cancellation, got %v", cause)
	}
	t.Log("First close succeeds and sends one CLOSE. Repeated closes report invalid argument even after context cancellation.")

	opened, err = share.Open(file)
	check(err)
	if cause := closeCause(t, opened.Close()); cause != os.ErrPermission {
		t.Fatalf("expected permission denied, got %v", cause)
	}
	check(opened.Close())
	if cause := closeCause(t, opened.Close()); cause != os.ErrInvalid {
		t.Fatalf("expected invalid argument after close retry, got %v", cause)
	}
	t.Log("Failed close reports permission denied. A retry succeeds using the same handle.")

	if cause := closeCause(t, share.WriteFile(file, []byte{1}, 0666)); cause != os.ErrPermission {
		t.Fatalf("expected permission denied on WriteFile close, got %v", cause)
	}
	writeError, ok := share.WriteFile(file, []byte{1}, 0666).(*os.PathError)
	if !ok || writeError.Op != "write" || writeError.Path != file {
		t.Fatalf("expected a WriteFile write path error, got %v", writeError)
	}
	if cause, ok := writeError.Err.(*smb.ResponseError); !ok || cause.Code != uint32(erref.STATUS_DISK_FULL) {
		t.Fatalf("expected disk full on WriteFile write, got %v", writeError)
	}
	t.Log("WriteFile reports a close path error after a successful write and keeps a prior write error.")

	data, err := share.ReadFile(file)
	check(err)
	if len(data) != 0 {
		t.Fatalf("read an empty file: got %d bytes", len(data))
	}
	t.Log("Normal ReadFile cleanup sends one CLOSE.")

	ctx, cancelOpen := context.WithCancel(context.Background())
	defer cancelOpen()
	opened, err = share.WithContext(ctx).Open(file)
	check(err)
	cancelOpen()
	_, err = opened.Seek(5, io.SeekStart)
	check(err)
	if n, err := opened.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read with canceled context = %d, %v", n, err)
	}
	if n, err := opened.WriteString(""); n != 0 || err != nil {
		t.Fatalf("empty write with canceled context = %d, %v", n, err)
	}
	if n, err := opened.WriteString("a"); n != -1 || !isCanceledPath(err, "write") {
		t.Fatalf("write with canceled context = %d, %v", n, err)
	}
	if offset, err := opened.Seek(0, io.SeekCurrent); offset != 4 || err != nil {
		t.Fatalf("position after canceled write = %d, %v", offset, err)
	}
	t.Log("Empty I/O completes locally. A canceled nonempty sequential write moves the position back by one.")
	for i := 0; i < 2; i++ {
		cause := closeCause(t, opened.Close())
		if canceled, ok := cause.(*smb.ContextError); !ok || canceled.Err != context.Canceled {
			t.Fatalf("expected a canceled context error, got %v", cause)
		}
	}
	check(share.Umount())
	<-done
	t.Log("Canceled close leaves the handle open and sends no CLOSE. Cleanup disconnects the tree.")
}

func TestAbandonedFileClose(t *testing.T) {
	for _, name := range []string{"open", "denied explicit close"} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			deadline := time.Now().Add(5 * time.Second)
			check(client.SetDeadline(deadline))
			check(server.SetDeadline(deadline))

			denyFirst := name == "denied explicit close"
			closed, peerResult := make(chan struct{}), make(chan interface{}, 1)
			go func() {
				defer func() { peerResult <- recover() }()
				handshake(server)
				id := serveOpen(server)
				if denyFirst {
					serveCloseHandle(server, id, erref.STATUS_ACCESS_DENIED)
				}
				serveCloseHandle(server, id, 0)
				close(closed)
				reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
			}()

			dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
				Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			abandonFile(t, share, denyFirst)

			// GC schedules finalizers without waiting for them. Keep the tree live until the peer sees CLOSE.
			runtime.GC()
			ticker := time.NewTicker(20 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-closed:
					check(share.Umount())
					if err := <-peerResult; err != nil {
						t.Fatalf("peer after CLOSE: %v", err)
					}
					return
				case err := <-peerResult:
					t.Fatalf("peer waiting for automatic CLOSE: %v", err)
				case <-ticker.C:
					runtime.GC()
				}
			}
		})
	}
}

//go:noinline
func abandonFile(t *testing.T, share *smb.Share, denyFirst bool) {
	t.Helper()
	opened, err := share.Open(file)
	check(err)
	if denyFirst {
		if cause := closeCause(t, opened.Close()); cause != os.ErrPermission {
			t.Fatalf("expected permission denied on explicit close, got %v", cause)
		}
	}
	runtime.KeepAlive(opened)
}

func TestFileReadEof(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	go func() {
		defer server.Close()
		handshake(server)
		serveOpen(server)
		reply(server, receive(server, w.SMB2_READ), 1, 0, &w.ReadResponse{Data: []byte{1, 2}})
		reply(server, receive(server, w.SMB2_READ), 1, erref.STATUS_END_OF_FILE, &w.ErrorResponse{})
		receive(server, w.SMB2_READ)
	}()

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	opened, err := share.Open(file)
	check(err)
	data := make([]byte, 3)
	if n, err := opened.Read(data); n != 2 || err != nil || data[0] != 1 || data[1] != 2 {
		t.Fatalf("short read = %d, %v, %v", n, err, data)
	}
	if n, err := opened.Read(data); n != 0 || err != io.EOF {
		t.Fatalf("file EOF = %d, %v", n, err)
	}
	n, err := opened.Read(data)
	path, ok := err.(*os.PathError)
	if n != 0 || !ok || path.Op != "read" || path.Path != file {
		t.Fatalf("read at transport EOF = %d, %v", n, err)
	}
	if cause, ok := path.Err.(*smb.TransportError); !ok || cause.Err != io.EOF {
		t.Fatalf("transport EOF cause = %v", path.Err)
	}
	if offset, err := opened.Seek(0, io.SeekCurrent); offset != 2 || err != nil {
		t.Fatalf("position after EOF = %d, %v", offset, err)
	}
}

func TestFileReadTransportEnding(t *testing.T) {
	const start = 1
	const transportHeaderSize = 4
	// The next frame announces an ordinary two-byte READ reply. Its available
	// payload prefix begins with the SMB2 protocol ID.
	responsePrefix := []byte{0, 0, 0, 64 + 16 + 2, 0xfe, 'S', 'M', 'B'}
	for _, test := range []struct {
		name        string
		prefixBytes int
		wantCause   error
	}{
		{"between frames", 0, io.EOF},
		{"partial transport header", 2, io.ErrUnexpectedEOF},
		{"transport header only", transportHeaderSize, io.EOF},
		{"partial transport body", len(responsePrefix), io.ErrUnexpectedEOF},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			deadline := time.Now().Add(5 * time.Second)
			check(client.SetDeadline(deadline))
			check(server.SetDeadline(deadline))
			go func() {
				defer server.Close()
				handshake(server)
				id := serveOpen(server)
				receiveFileCloseRead(server, start, *id)
				if test.prefixBytes != 0 {
					_, err := server.Write(responsePrefix[:test.prefixBytes])
					check(err)
				}
			}()

			dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
				Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			opened, err := share.Open(file)
			check(err)
			_, err = opened.Seek(start, io.SeekStart)
			check(err)

			initialBuffer := [2]byte{0xaa, 0xbb}
			buffer := initialBuffer
			n, err := opened.Read(buffer[:])
			path, ok := err.(*os.PathError)
			if n != 0 || !ok || path.Op != "read" || path.Path != file {
				t.Fatalf("READ = %d, %T %v, want zero bytes and read path error for %s", n, err, err, file)
			}
			if cause, ok := path.Err.(*smb.TransportError); !ok || cause.Err != test.wantCause {
				t.Fatalf("READ path cause = %T %v, want TransportError wrapping %v", path.Err, path.Err, test.wantCause)
			}
			if position, err := opened.Seek(0, io.SeekCurrent); position != start || err != nil {
				t.Fatalf("READ position = %d, %v, want %d", position, err, start)
			}
			if buffer != initialBuffer {
				t.Fatalf("READ buffer = %x, want %x", buffer, initialBuffer)
			}
		})
	}
}

func isCanceledPath(err error, operation string) bool {
	path, ok := err.(*os.PathError)
	if !ok || path.Op != operation || path.Path != file {
		return false
	}
	cause, ok := path.Err.(*smb.ContextError)
	return ok && cause.Err == context.Canceled && cause.Error() == "context canceled"
}

func closeCause(t *testing.T, err error) error {
	t.Helper()
	path, ok := err.(*os.PathError)
	if !ok || path.Op != "close" || path.Path != file {
		t.Fatalf("expected a close path error for %s, got %v", file, err)
	}
	return path.Err
}

type treeDisconnectResponse struct{ w.TreeDisconnectResponse }

// The pinned encoder's Size omits the SMB header.
func (*treeDisconnectResponse) Size() int { return 64 + 4 }

func serveOpen(conn net.Conn) *w.FileId {
	now := &w.Filetime{}
	fileID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	reply(conn, receive(conn, w.SMB2_CREATE), 1, 0, &w.CreateResponse{
		FileId: fileID, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
	})
	return fileID
}

func serveWriteFile(conn net.Conn, status erref.NtStatus) {
	fileID := serveOpen(conn)
	packet := receive(conn, w.SMB2_WRITE)
	request := w.WriteRequestDecoder(packet.Data())
	if request.IsInvalid() || *request.FileId().Decode() != *fileID || request.Length() != 1 {
		panic("invalid WRITE request")
	}
	if status == 0 {
		reply(conn, packet, 1, 0, &w.WriteResponse{Count: 1})
	} else {
		reply(conn, packet, 1, status, &w.ErrorResponse{})
	}
	serveCloseHandle(conn, fileID, erref.STATUS_ACCESS_DENIED)
}

func serveClose(conn net.Conn, statuses ...erref.NtStatus) {
	serveCloseHandle(conn, serveOpen(conn), statuses...)
}

func serveCloseHandle(conn net.Conn, fileID *w.FileId, statuses ...erref.NtStatus) {
	now := &w.Filetime{}
	for _, status := range statuses {
		packet := receive(conn, w.SMB2_CLOSE)
		request := w.CloseRequestDecoder(packet.Data())
		if request.IsInvalid() || *request.FileId().Decode() != *fileID {
			panic("invalid CLOSE request")
		}
		if status == 0 {
			reply(conn, packet, 1, 0, &w.CloseResponse{
				CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
		} else {
			reply(conn, packet, 1, status, &w.ErrorResponse{})
		}
	}
}
