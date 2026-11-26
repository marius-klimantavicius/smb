// Run alongside generate-read-file.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"context"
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
