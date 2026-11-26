// Run alongside generate-read-file.go and file-close_test.go in a disposable go-smb2 v1.1.0 checkout.
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestAppendShareCancellation(t *testing.T) {
	client, server := deadlinePair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		handshake(server)
		serveOpen(server)
		receive(server, w.SMB2_QUERY_INFO)
		cancel()
	}()
	dialer := deadlineDialer()
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	file, err := share.WithContext(ctx).OpenFile("remote.bin", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0666)
	if err != nil {
		t.Fatalf("append after canceled size query: %v", err)
	}
	if offset, err := file.Seek(0, io.SeekCurrent); offset != 0 || err != nil {
		t.Fatalf("append position = %d, %v", offset, err)
	}
}

func TestMkdirAllExistingFile(t *testing.T) {
	for _, name := range []string{"./data/report", "./data/report/child"} {
		t.Run(name, func(t *testing.T) {
			client, server := deadlinePair(t)
			go func() {
				handshake(server)
				if name == "./data/report/child" {
					reply(server, receive(server, w.SMB2_CREATE), 1, erref.STATUS_OBJECT_PATH_NOT_FOUND, &w.ErrorResponse{})
				}
				serveClose(server, 0)
			}()
			dialer := deadlineDialer()
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			err = share.MkdirAll(name, 0755)
			var pe *os.PathError
			if !errors.As(err, &pe) || pe.Op != "mkdir" || pe.Path != `data\report` || pe.Err != syscall.ENOTDIR {
				t.Fatalf("unexpected MkdirAll result: %v", err)
			}
		})
	}
}

func TestMkdirAllRecheckCancellation(t *testing.T) {
	client, server := deadlinePair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		handshake(server)
		reply(server, receive(server, w.SMB2_CREATE), 1, erref.STATUS_OBJECT_NAME_NOT_FOUND, &w.ErrorResponse{})
		reply(server, receive(server, w.SMB2_CREATE), 1, erref.STATUS_OBJECT_NAME_COLLISION, &w.ErrorResponse{})
		query := w.CreateRequestDecoder(receive(server, w.SMB2_CREATE).Data())
		if query.CreateDisposition() != w.FILE_OPEN || query.CreateOptions()&w.FILE_OPEN_REPARSE_POINT == 0 {
			t.Errorf("expected Lstat after the name collision")
		}
		cancel()
	}()
	dialer := deadlineDialer()
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	err = share.WithContext(ctx).MkdirAll("leaf", 0755)
	var pathError *os.PathError
	if !errors.As(err, &pathError) || pathError.Op != "mkdir" || pathError.Path != "leaf" || !errors.Is(err, os.ErrExist) {
		t.Fatalf("unexpected MkdirAll result: %v", err)
	}
}

func TestContextDeadline(t *testing.T) {
	for _, test := range []struct {
		name    string
		during  bool
		timeout bool
	}{
		{"before/deadline", false, true},
		{"before/manual", false, false},
		{"during/deadline", true, true},
		{"during/manual", true, false},
	} {
		t.Run("dial/"+test.name, func(t *testing.T) {
			client, server := deadlinePair(t)
			ctx, cancel := deadlineContext(test.during, test.timeout)
			defer cancel()

			dialer := deadlineDialer()
			result := make(chan error, 1)
			go func() {
				_, err := dialer.DialContext(ctx, client)
				result <- err
			}()
			if test.during {
				receive(server, w.SMB2_NEGOTIATE)
				if !test.timeout {
					cancel()
				}
			}
			assertContextError(t, <-result, test.timeout, "")
			check(client.Close())
			var extra [1]byte
			if n, err := server.Read(extra[:]); n != 0 || err != io.EOF {
				t.Fatalf("canceled dial sent extra bytes or failed to close: %d, %v", n, err)
			}
		})

		t.Run("read/"+test.name, func(t *testing.T) {
			client, server := deadlinePair(t)
			ready := make(chan struct{})
			pending := make(chan struct{})
			finished := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				handshake(server)
				serveClose(server)
				close(ready)
				if test.during {
					read := receive(server, w.SMB2_READ)
					close(pending)
					<-finished
					reply(server, read, 1, 0, &w.ReadResponse{Data: []byte{42}})
				}
				// The canceled handle's close sends nothing. An uncanceled view can still use the tree.
				serveClose(server, 0)
				reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
			}()

			dialer := deadlineDialer()
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			// Open while the context is live, then either end it or leave the READ pending.
			var ctx context.Context
			var cancel context.CancelFunc
			if test.timeout {
				ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(context.Background())
			}
			defer cancel()
			opened, err := share.WithContext(ctx).Open(file)
			check(err)
			<-ready
			if !test.during {
				if !test.timeout {
					cancel()
				}
				<-ctx.Done()
			}
			var buffer [4]byte
			result := make(chan error, 1)
			go func() {
				_, err := opened.Read(buffer[:])
				result <- err
			}()
			if test.during {
				<-pending
				if !test.timeout {
					cancel()
				}
			}
			assertContextError(t, <-result, test.timeout, "read")
			close(finished)
			assertContextError(t, opened.Close(), test.timeout, "close")
			if buffer != [4]byte{} {
				t.Fatalf("the canceled READ changed the caller's buffer: %v", buffer)
			}

			ordinary, err := share.Open(file)
			check(err)
			check(ordinary.Close())
			check(share.Umount())
			<-done
		})
		if test.during {
			t.Run("seek-end/"+test.name, func(t *testing.T) { testSeekEndContext(t, test.timeout) })
		}
	}
}

func testSeekEndContext(t *testing.T, timeout bool) {
	client, server := deadlinePair(t)
	go handshake(server)
	dialer := deadlineDialer()
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)

	ctx, cancel := deadlineContext(true, timeout)
	defer cancel()
	fileID := make(chan *w.FileId, 1)
	go func() { fileID <- serveOpen(server) }()
	opened, err := share.WithContext(ctx).Open(file)
	check(err)
	id := <-fileID
	seekEnd := func() error {
		offset, err := opened.Seek(0, io.SeekEnd)
		if offset != -1 {
			t.Errorf("SeekEnd returned offset %d, want -1", offset)
		}
		return err
	}

	result := make(chan error, 1)
	go func() { result <- seekEnd() }()
	pending := receive(server, w.SMB2_QUERY_INFO)
	query := w.QueryInfoRequestDecoder(pending.Data())
	if query.IsInvalid() || *query.FileId().Decode() != *id || query.InfoType() != w.SMB2_0_INFO_FILE ||
		query.FileInfoClass() != w.FileStandardInformation || query.OutputBufferLength() != 24 {
		t.Fatal("expected a 24-byte file standard information query on the open handle")
	}
	if !timeout {
		cancel()
	}
	assertContextError(t, <-result, timeout, "seek")
	reply(server, pending, 1, erref.STATUS_FILE_CLOSED, &w.ErrorResponse{})
	assertContextError(t, seekEnd(), timeout, "seek")

	// The repeated lookup sent no QUERY_INFO. The next request comes from the original share.
	go func() { result <- share.Umount() }()
	reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	check(<-result)
}

func deadlinePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	check(err)
	t.Cleanup(func() { client.Close() })
	server, err := listener.Accept()
	check(err)
	t.Cleanup(func() { server.Close() })
	guard := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(guard))
	check(server.SetDeadline(guard))
	return client, server
}

func deadlineDialer() smb.Dialer {
	return smb.Dialer{
		MaxCreditBalance: 1,
		Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator:        &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
	}
}

func deadlineContext(during, timeout bool) (context.Context, context.CancelFunc) {
	if timeout {
		if during {
			return context.WithTimeout(context.Background(), 500*time.Millisecond)
		}
		return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	}
	ctx, cancel := context.WithCancel(context.Background())
	if !during {
		cancel()
	}
	return ctx, cancel
}

func assertContextError(t *testing.T, err error, timeout bool, operation string) {
	t.Helper()
	if os.IsTimeout(err) != timeout {
		t.Fatalf("os.IsTimeout(%T) = %t, want %t", err, os.IsTimeout(err), timeout)
	}
	if operation != "" {
		var path *os.PathError
		if !errors.As(err, &path) || path.Op != operation || path.Path != file {
			t.Fatalf("expected %s path error for %s, got %v", operation, file, err)
		}
	}
	var cause *smb.ContextError
	want := context.Canceled
	if timeout {
		want = context.DeadlineExceeded
	}
	if !errors.As(err, &cause) || !errors.Is(cause.Err, want) || cause.Timeout() != timeout {
		t.Fatalf("expected context cause %v and Timeout()=%t, got %v", want, timeout, err)
	}
	t.Logf("ContextError.Err=%v, Timeout()=%t", cause.Err, cause.Timeout())
}

func TestTimeoutPredicateWrappers(t *testing.T) {
	path := func(err error) error { return &os.PathError{Op: "read", Path: file, Err: err} }
	link := func(err error) error { return &os.LinkError{Op: "copy", Old: file, New: "other", Err: err} }
	deadline := &smb.ContextError{Err: context.DeadlineExceeded}
	for _, err := range []error{deadline, context.DeadlineExceeded, path(deadline), link(deadline),
		link(path(deadline)), path(path(deadline)), syscall.ETIMEDOUT, syscall.EWOULDBLOCK} {
		if !os.IsTimeout(err) {
			t.Errorf("missed timeout on %T: %v", err, err)
		}
	}
	for _, err := range []error{nil, &smb.ContextError{Err: context.Canceled}, path(link(deadline)),
		link(link(deadline)), path(&smb.TransportError{Err: deadline}), errors.New("context deadline exceeded")} {
		if os.IsTimeout(err) {
			t.Errorf("unexpected timeout on %T: %v", err, err)
		}
	}
}

func TestMetadataCloseContext(t *testing.T) {
	client, server := deadlinePair(t)
	go handshake(server)
	dialer := deadlineDialer()
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	for _, operation := range []string{"stat", "lstat", "truncate", "truncate-error", "chtimes", "symlink", "symlink-error"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			view := share.WithContext(ctx)
			result := make(chan error, 1)
			go func() {
				var err error
				switch operation {
				case "stat":
					_, err = view.Stat(file)
				case "lstat":
					_, err = view.Lstat(file)
				case "truncate", "truncate-error":
					err = view.Truncate(file, 4)
				case "chtimes":
					err = view.Chtimes(file, time.Unix(1000, 0), time.Unix(2000, 0))
				case "symlink", "symlink-error":
					err = view.Symlink("target", file)
				}
				result <- err
			}()
			id := serveOpen(server)
			if operation == "symlink" || operation == "symlink-error" {
				req := receive(server, w.SMB2_IOCTL)
				if operation == "symlink-error" {
					reply(server, req, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
					reply(server, receive(server, w.SMB2_SET_INFO), 1, 0, &w.SetInfoResponse{})
				} else {
					reply(server, req, 1, 0, &w.IoctlResponse{CtlCode: w.FSCTL_SET_REPARSE_POINT, FileId: id, Flags: w.SMB2_0_IOCTL_IS_FSCTL})
				}
			}
			if operation == "truncate" || operation == "chtimes" {
				reply(server, receive(server, w.SMB2_SET_INFO), 1, 0, &w.SetInfoResponse{})
			}
			if operation == "truncate-error" {
				reply(server, receive(server, w.SMB2_SET_INFO), 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
			}
			pending := receive(server, w.SMB2_CLOSE)
			if *w.CloseRequestDecoder(pending.Data()).FileId().Decode() != *id {
				t.Fatal("CLOSE used a different file ID")
			}
			cancel()
			errorOp := operation
			if operation == "lstat" {
				errorOp = "stat"
			}
			err := <-result
			if operation == "symlink-error" || operation == "truncate-error" {
				var path *os.PathError
				if !errors.As(err, &path) || path.Op+"-error" != operation || path.Path != file || !errors.Is(err, os.ErrPermission) {
					t.Fatalf("unexpected %s result: %v", operation, err)
				}
			} else {
				assertContextError(t, err, false, errorOp)
			}
			now := &w.Filetime{}
			reply(server, pending, 1, 0, &w.CloseResponse{
				CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
		})
	}
	done := make(chan error, 1)
	go func() { done <- share.Umount() }()
	reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	check(<-done)
}

func TestPathOperationCancellation(t *testing.T) {
	for _, operation := range []string{"rename", "readlink", "symlink", "truncate", "chtimes", "chmod", "statfs"} {
		t.Run(operation, func(t *testing.T) {
			const input, path = "./data/source", `data\source`
			const destination, newPath = "./data/moved", `data\moved`
			client, server := deadlinePair(t)
			go handshake(server)
			dialer := deadlineDialer()
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			view := share.WithContext(ctx)
			result := make(chan error, 1)
			go func() {
				var err error
				switch operation {
				case "rename":
					err = view.Rename(input, destination)
				case "readlink":
					_, err = view.Readlink(input)
				case "symlink":
					err = view.Symlink("target", input)
				case "truncate":
					err = view.Truncate(input, 4)
				case "chtimes":
					err = view.Chtimes(input, time.Unix(0, 0), time.Unix(0, 0))
				case "chmod":
					err = view.Chmod(input, 0400)
				case "statfs":
					_, err = view.Statfs(input)
				}
				result <- err
			}()
			serveOpen(server)
			switch operation {
			case "readlink", "symlink":
				receive(server, w.SMB2_IOCTL)
			case "chmod", "statfs":
				receive(server, w.SMB2_QUERY_INFO)
			default:
				receive(server, w.SMB2_SET_INFO)
			}
			cancel()
			err = <-result
			if operation == "rename" {
				var link *os.LinkError
				if !errors.As(err, &link) || link.Op != operation || link.Old != path || link.New != newPath {
					t.Fatalf("unexpected rename result: %v", err)
				}
				assertContextError(t, link.Err, false, "")
			} else {
				var pathErr *os.PathError
				if !errors.As(err, &pathErr) || pathErr.Op != operation || pathErr.Path != path {
					t.Fatalf("unexpected %s result: %v", operation, err)
				}
				assertContextError(t, pathErr.Err, false, "")
			}
			// The canceled operation returns without sending CLOSE or setting delete disposition.
			go func() { result <- share.Umount() }()
			reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
			check(<-result)
		})
	}
}

func TestWholeFileCloseContext(t *testing.T) {
	for _, test := range []struct {
		name            string
		write, ioFailed bool
	}{
		{"read", false, false}, {"read-error", false, true},
		{"write", true, false}, {"write-error", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := deadlinePair(t)
			go handshake(server)
			dialer := deadlineDialer()
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			view := share.WithContext(ctx)
			result := make(chan error, 1)
			var data []byte
			go func() {
				var err error
				if test.write {
					err = view.WriteFile(file, []byte{42}, 0666)
				} else {
					data, err = view.ReadFile(file)
				}
				result <- err
			}()
			serveOpen(server)
			if test.write {
				req := receive(server, w.SMB2_WRITE)
				if test.ioFailed {
					reply(server, req, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
				} else {
					reply(server, req, 1, 0, &w.WriteResponse{Count: 1})
				}
			} else {
				reply(server, receive(server, w.SMB2_READ), 1, 0, &w.ReadResponse{Data: []byte{42}})
				status := erref.STATUS_END_OF_FILE
				if test.ioFailed {
					status = erref.STATUS_ACCESS_DENIED
				}
				reply(server, receive(server, w.SMB2_READ), 1, status, &w.ErrorResponse{})
			}
			receive(server, w.SMB2_CLOSE)
			cancel()
			err = <-result
			if !test.write && (len(data) != 1 || data[0] != 42) {
				t.Fatalf("ReadFile returned data %v", data)
			}
			if test.ioFailed {
				op := "read"
				if test.write {
					op = "write"
				}
				var path *os.PathError
				if !errors.As(err, &path) || path.Op != op || path.Path != file || !errors.Is(err, os.ErrPermission) {
					t.Fatalf("unexpected %s error: %v", op, err)
				}
			} else if test.write {
				assertContextError(t, err, false, "close")
			} else {
				check(err)
			}
		})
	}
}

func TestWholeFileCanceledIO(t *testing.T) {
	for _, op := range []string{"read", "write"} {
		t.Run(op, func(t *testing.T) {
			client, server := deadlinePair(t)
			go handshake(server)
			dialer := deadlineDialer()
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			view := share.WithContext(ctx)
			result := make(chan error, 1)
			var data []byte
			go func() {
				var err error
				if op == "read" {
					data, err = view.ReadFile(file)
				} else {
					err = view.WriteFile(file, []byte{42}, 0666)
				}
				result <- err
			}()

			serveOpen(server)
			var command uint16 = w.SMB2_WRITE
			if op == "read" {
				command = w.SMB2_READ
				reply(server, receive(server, command), 1, 0, &w.ReadResponse{Data: []byte{42}})
			} else {
				reply(server, receive(server, command), 1, 0, &w.WriteResponse{Count: 0})
			}
			pending := receive(server, command)
			cancel()
			select {
			case err = <-result:
				assertContextError(t, err, false, op)
			case <-time.After(3 * time.Second):
				t.Fatal("whole-file operation still waiting after share cancellation")
			}
			if op == "read" && (len(data) != 1 || data[0] != 42) {
				t.Fatalf("ReadFile returned %v after cancellation", data)
			}
			reply(server, pending, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
			go func() { result <- share.Umount() }()
			reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
			check(<-result)
		})
	}
}

// A supplied connection can report a filesystem error unrelated to the remote path.
type missingSourceConn struct{ net.Conn }

func (c missingSourceConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		return n, os.ErrNotExist
	}
	return n, err
}

func TestRemoveAllWithMissingTransportSource(t *testing.T) {
	client, server := deadlinePair(t)
	go func() {
		handshake(server)
		receive(server, w.SMB2_CREATE)
		server.Close()
	}()
	dialer := deadlineDialer()
	session, err := dialer.Dial(missingSourceConn{client})
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	err = share.RemoveAll("target")
	path, ok := err.(*os.PathError)
	if !ok || path.Op != "stat" || path.Path != "target" || os.IsNotExist(err) {
		t.Fatalf("RemoveAll returned %v, want stat transport error", err)
	}
	transport, ok := path.Err.(*smb.TransportError)
	if !ok || transport.Err != os.ErrNotExist {
		t.Fatalf("stat cause = %v, want original error in TransportError", path.Err)
	}
}

func TestRemoteFileErrorPredicates(t *testing.T) {
	client, server := deadlinePair(t)
	go handshake(server)
	dialer := deadlineDialer()
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	for _, status := range []erref.NtStatus{erref.STATUS_OBJECT_NAME_COLLISION, erref.STATUS_OBJECT_NAME_NOT_FOUND,
		erref.STATUS_OBJECT_PATH_NOT_FOUND, erref.STATUS_ACCESS_DENIED, erref.STATUS_CANNOT_DELETE, erref.STATUS_NO_SUCH_FILE} {
		go func() { reply(server, receive(server, w.SMB2_CREATE), 1, status, &w.ErrorResponse{}) }()
		_, err := share.Open("target")
		path, ok := err.(*os.PathError)
		if !ok {
			t.Fatalf("open: got %v, want path error", err)
		}
		for _, e := range []error{path, path.Err, &os.LinkError{Op: "rename", Old: "target", New: "other", Err: path.Err}} {
			if os.IsExist(e) != (status == erref.STATUS_OBJECT_NAME_COLLISION) ||
				os.IsNotExist(e) != (status == erref.STATUS_OBJECT_NAME_NOT_FOUND || status == erref.STATUS_OBJECT_PATH_NOT_FOUND) ||
				os.IsPermission(e) != (status == erref.STATUS_ACCESS_DENIED || status == erref.STATUS_CANNOT_DELETE) {
				t.Fatalf("unexpected classification of %v for %v", e, status)
			}
		}
		for _, e := range []error{&smb.TransportError{Err: path.Err}, &os.PathError{Op: "open", Path: "target", Err: path}} {
			if os.IsExist(e) || os.IsNotExist(e) || os.IsPermission(e) {
				t.Fatalf("unexpected classification through %T for %v", e, status)
			}
		}
	}
}
