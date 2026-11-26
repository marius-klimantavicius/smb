// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

func TestShareUnmount(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	pending := make(chan struct{})
	canceled := make(chan struct{})
	extra := make(chan error, 1)
	go func() {
		handshake(server)
		serveUnmount := func(status erref.NtStatus, response w.Packet) {
			reply(server, receiveUnmount(server), 1, status, response)
		}
		serveUnmount(erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		serveUnmount(0, &treeDisconnectResponse{})
		serveUnmount(0, &treeDisconnectResponse{})
		serveUnmount(erref.STATUS_NETWORK_NAME_DELETED, &w.ErrorResponse{})
		serveUnmount(0, &w.ErrorResponse{}) // Invalid TREE_DISCONNECT success body.

		request := receiveUnmount(server)
		close(pending)
		// The next request confirms that the previous send has completed.
		serveUnmount(0, &treeDisconnectResponse{})
		<-canceled
		reply(server, request, 1, 0, &treeDisconnectResponse{})
		serveUnmount(erref.STATUS_NETWORK_NAME_DELETED, &w.ErrorResponse{})

		var trailing [1]byte
		_, err := server.Read(trailing[:])
		extra <- err
	}()

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	view := share.WithContext(ctx)
	assertUnmountContext(t, view.Umount(), context.Canceled)

	if err := share.Umount(); err != os.ErrPermission {
		t.Fatalf("first unmount = %v, want permission denied", err)
	}
	check(share.Umount()) // Retry after refusal.
	check(share.Umount()) // The peer can accept another explicit unmount.
	assertDeletedTree := func(err error) {
		t.Helper()
		response, ok := err.(*smb.ResponseError)
		if !ok || response.Code != uint32(erref.STATUS_NETWORK_NAME_DELETED) {
			t.Fatalf("unmount = %v, want STATUS_NETWORK_NAME_DELETED", err)
		}
	}
	assertDeletedTree(share.Umount())
	assertUnmountContext(t, view.Umount(), context.Canceled)
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	assertUnmountContext(t, share.WithContext(expired).Umount(), context.DeadlineExceeded)

	live := view.WithContext(context.Background())
	err = live.Umount()
	if invalid, ok := err.(*smb.InvalidResponseError); !ok || invalid.Message != "broken tree disconnect response format" {
		t.Fatalf("unmount with malformed reply = %v", err)
	}
	inFlight, cancelFlight := context.WithCancel(context.Background())
	defer cancelFlight()
	result := make(chan error, 1)
	go func() { result <- share.WithContext(inFlight).Umount() }()
	<-pending
	check(live.Umount())
	cancelFlight()
	err = <-result
	close(canceled)
	assertUnmountContext(t, err, context.Canceled)
	assertDeletedTree(live.Umount())
	check(client.Close())
	if err := <-extra; err != io.EOF {
		t.Fatalf("unexpected bytes after the final unmount: %v", err)
	}
}

func TestShareOperationsAfterUnmount(t *testing.T) {
	const directory = "entries"
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	pending := make(chan struct{})
	canceled := make(chan struct{})
	extra := make(chan error, 1)
	go func() {
		handshake(server)
		fileID := serveOpen(server)
		dirID := serveOpen(server)
		reply(server, receiveUnmount(server), 1, 0, &treeDisconnectResponse{})
		receiveMounted := func(command uint16) w.PacketCodec {
			request := receive(server, command)
			if request.SessionId() != 13 || request.TreeId() != 17 {
				panic("expected the original session and tree IDs after unmount")
			}
			return request
		}
		receiveCreate := func(name string, disposition, options uint32) w.PacketCodec {
			request := receiveMounted(w.SMB2_CREATE)
			create := w.CreateRequestDecoder(request.Data())
			if create.IsInvalid() || create.CreateDisposition() != disposition || create.CreateOptions() != options ||
				utf16le.DecodeToString(request[int(create.NameOffset()):int(create.NameOffset())+int(create.NameLength())]) != name {
				panic("unexpected CREATE for " + name)
			}
			return request
		}
		reply(server, receiveCreate(file, w.FILE_OPEN, w.FILE_SYNCHRONOUS_IO_NONALERT),
			1, erref.STATUS_INVALID_PARAMETER, &w.ErrorResponse{})
		reply(server, receiveCreate(directory, w.FILE_CREATE, w.FILE_DIRECTORY_FILE),
			1, erref.STATUS_INVALID_PARAMETER, &w.ErrorResponse{})
		now := &w.Filetime{}
		reply(server, receiveCreate(file, w.FILE_OPEN, 0), 1, 0, &w.CreateResponse{
			FileId: fileID, EndofFile: 3, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		serveCloseHandle(server, fileID, 0)

		read := receiveMounted(w.SMB2_READ)
		if *w.ReadRequestDecoder(read.Data()).FileId().Decode() != *fileID {
			panic("the read lost the original file ID")
		}
		reply(server, read, 1, 0, &w.ReadResponse{Data: []byte{42}})
		query := receiveMounted(w.SMB2_QUERY_DIRECTORY)
		if *w.QueryDirectoryRequestDecoder(query.Data()).FileId().Decode() != *dirID {
			panic("the directory query lost the original file ID")
		}
		reply(server, query, 1, erref.STATUS_NETWORK_NAME_DELETED, &w.ErrorResponse{})

		read = receiveMounted(w.SMB2_READ)
		close(pending)
		<-canceled
		reply(server, read, 1, 0, &w.ReadResponse{Data: []byte{99}})
		reply(server, receiveCreate(directory, w.FILE_OPEN, w.FILE_SYNCHRONOUS_IO_NONALERT),
			1, erref.STATUS_NETWORK_NAME_DELETED, &w.ErrorResponse{})
		serveCloseHandle(server, dirID, 0)

		var trailing [1]byte
		_, err := server.Read(trailing[:])
		extra <- err
	}()

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	view := share.WithContext(context.Background())
	inFlight, cancelFlight := context.WithCancel(context.Background())
	defer cancelFlight()
	opened, err := view.WithContext(inFlight).OpenFile(file, os.O_RDWR, 0)
	check(err)
	dir, err := share.Open(directory)
	check(err)
	check(view.Umount())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledView := share.WithContext(ctx)
	_, err = canceledView.Open(`\absolute`)
	if cause := unmountedPathCause(t, err, "open", `\absolute`); cause.Error() != `leading '\' is not allowed in this operation` {
		t.Fatalf("invalid path = %v", cause)
	}
	_, err = canceledView.Open(file)
	assertUnmountContext(t, unmountedPathCause(t, err, "open", file), context.Canceled)
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	err = view.WithContext(expired).Mkdir(directory, 0755)
	assertUnmountContext(t, unmountedPathCause(t, err, "mkdir", directory), context.DeadlineExceeded)

	assertStatus := func(err error, operation, path string, status erref.NtStatus) {
		t.Helper()
		cause := unmountedPathCause(t, err, operation, path)
		if response, ok := cause.(*smb.ResponseError); !ok || response.Code != uint32(status) {
			t.Fatalf("%s %s = %v, want status %#x", operation, path, cause, uint32(status))
		}
	}
	_, err = share.Open("./" + file)
	assertStatus(err, "open", file, erref.STATUS_INVALID_PARAMETER)
	assertStatus(canceledView.WithContext(context.Background()).Mkdir(directory, 0755),
		"mkdir", directory, erref.STATUS_INVALID_PARAMETER)
	info, err := view.Stat(file)
	check(err)
	if info.Size() != 3 {
		t.Fatalf("stat size = %d, want 3", info.Size())
	}

	buf := make([]byte, 1)
	if n, err := opened.ReadAt(buf, 0); n != 1 || err != nil || buf[0] != 42 {
		t.Fatalf("read from existing handle = %d, %v, %v", n, err, buf)
	}
	_, err = dir.Readdirnames(1)
	assertStatus(err, "readdir", directory, erref.STATUS_NETWORK_NAME_DELETED)

	result := make(chan error, 1)
	go func() {
		_, err := opened.ReadAt(buf, 0)
		result <- err
	}()
	<-pending
	cancelFlight()
	err = <-result
	close(canceled)
	assertUnmountContext(t, unmountedPathCause(t, err, "read", file), context.Canceled)
	_, err = view.ReadDir(directory)
	assertStatus(err, "open", directory, erref.STATUS_NETWORK_NAME_DELETED)
	if buf[0] != 42 {
		t.Fatalf("late read reply changed the buffer to %v", buf)
	}
	check(dir.Close())
	check(client.Close())
	if err := <-extra; err != io.EOF {
		t.Fatalf("unexpected bytes after the final operation: %v", err)
	}
}

func unmountedPathCause(t *testing.T, err error, operation, name string) error {
	t.Helper()
	if path, ok := err.(*os.PathError); ok && path.Op == operation && path.Path == name {
		return path.Err
	}
	t.Fatalf("expected path error for %s %s, got %v", operation, name, err)
	return nil
}

func receiveUnmount(conn net.Conn) w.PacketCodec {
	request := receive(conn, w.SMB2_TREE_DISCONNECT)
	if request.SessionId() != 13 || request.TreeId() != 17 || request.CreditCharge() != 1 ||
		!bytes.Equal(request.Data(), []byte{4, 0, 0, 0}) {
		panic("expected TREE_DISCONNECT for the mounted tree and session")
	}
	return request
}

func assertUnmountContext(t *testing.T, err, want error) {
	t.Helper()
	if cause, ok := err.(*smb.ContextError); !ok || cause.Err != want {
		t.Fatalf("unmount = %v, want context error %v", err, want)
	}
}
