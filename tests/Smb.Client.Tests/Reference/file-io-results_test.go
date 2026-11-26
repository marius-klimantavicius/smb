// Run with generate-read-file.go, file-close_test.go and file-offset_test.go in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"testing/iotest"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestStandaloneFileResults(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		read := func(offset uint64, length uint32, data string, status erref.NtStatus) {
			serveResultRead(server, id, offset, length, data, status)
		}
		write := func(offset uint64, data string, count uint32, status erref.NtStatus) {
			serveResultWrite(server, id, offset, data, count, status)
		}
		read(7, 2, "", erref.STATUS_END_OF_FILE)
		read(17, 2, "", erref.STATUS_END_OF_FILE)
		read(17, 2, "", 0)
		read(7, 2, "a", 0)
		read(8, 2, "bc", 0)
		read(10, 1, "", erref.STATUS_END_OF_FILE)
		read(10, 2, "de", 0)
		read(12, 1, "", erref.STATUS_ACCESS_DENIED)
		read(17, 2, "bc", 0)
		read(19, 1, "", erref.STATUS_END_OF_FILE)
		read(17, 2, "de", 0)
		read(19, 1, "", erref.STATUS_ACCESS_DENIED)
		write(17, "ab", 0, 0)
		write(17, "ab", 1, 0)
		write(18, "bc", 2, 0)
		write(10, "é", 2, 0)
		write(12, "A", 0, erref.STATUS_DISK_FULL)
		serveCloseHandle(server, id, 0)
		id = &w.FileId{}
		read(19, 2, "", erref.STATUS_INVALID_HANDLE)
		read(9, 2, "f", 0)
		write(19, "g", 1, 0)
		write(10, "h", 0, erref.STATUS_INVALID_HANDLE)
	})
	f, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	_, err = f.Seek(7, io.SeekStart)
	check(err)
	position := func(want int64) { checkOffsetPosition(t, f, want) }
	result := func(want int, wantErr error) func(int, error) {
		return func(n int, err error) {
			t.Helper()
			if n != want || err != wantErr {
				t.Fatalf("result = (%d, %v), want (%d, %v)", n, err, want, wantErr)
			}
		}
	}
	pathResult := func(want int, op string, wantErr error, status erref.NtStatus) func(int, error) {
		return func(n int, err error) {
			t.Helper()
			path, ok := err.(*os.PathError)
			if n != want || !ok || path.Op != op || path.Path != file {
				t.Fatalf("%s result = (%d, %v), want %d and path error", op, n, err, want)
			}
			if status == 0 {
				if path.Err != wantErr {
					t.Fatalf("path error cause = %v, wanted %v", path.Err, wantErr)
				}
			} else if cause, ok := path.Err.(*smb.ResponseError); !ok || cause.Code != uint32(status) {
				t.Fatalf("path error cause = %v, wanted status %#x", path.Err, uint32(status))
			}
		}
	}
	buffer := []byte("!!!!!")
	window := buffer[1:4]
	memory := func(want string) {
		t.Helper()
		if string(buffer) != want {
			t.Fatalf("buffer = %q, want %q", buffer, want)
		}
	}

	result(0, nil)(f.Read(nil))
	result(0, nil)(f.WriteString(""))
	result(-1, os.ErrInvalid)(f.ReadAt(window, -1))
	pathResult(-1, "write", os.ErrInvalid, 0)(f.WriteAt(nil, -1))
	position(7)
	n, eof := f.Read(window)
	result(0, io.EOF)(n, eof)
	if eof.Error() != "EOF" {
		t.Fatalf("file EOF message = %q", eof.Error())
	}
	result(0, eof)(f.ReadAt(window, 17))
	position(7)
	memory("!!!!!")
	result(0, nil)(f.ReadAt(window, 17))
	position(7)
	memory("!!!!!")
	result(1, nil)(f.Read(window))
	position(8)
	memory("!a!!!")
	result(2, nil)(f.Read(window))
	position(10)
	memory("!bc!!")
	pathResult(0, "read", os.ErrPermission, 0)(f.Read(window))
	position(10)
	memory("!de!!")
	result(2, nil)(f.ReadAt(window, 17))
	position(10)
	memory("!bc!!")
	pathResult(0, "read", os.ErrPermission, 0)(f.ReadAt(window, 17))
	position(10)
	memory("!de!!")
	result(3, nil)(f.WriteAt([]byte("abc"), 17))
	position(10)
	pathResult(-1, "write", nil, erref.STATUS_DISK_FULL)(f.WriteString("éA"))
	position(9)
	check(f.Close())
	result(0, nil)(f.Read(nil))
	result(0, nil)(f.WriteString(""))
	pathResult(0, "read", nil, erref.STATUS_INVALID_HANDLE)(f.ReadAt(window, 19))
	result(1, nil)(f.Read(window))
	memory("!fe!!")
	result(1, nil)(f.WriteAt([]byte("g"), 19))
	pathResult(-1, "write", nil, erref.STATUS_INVALID_HANDLE)(f.Write([]byte("h")))
	position(9)
	t.Log("Verified counts, buffer contents, positions, error types and cleared file IDs for standalone I/O.")
}

func TestWriteFileWithEmptyReply(t *testing.T) {
	cases := []struct {
		writeStatus erref.NtStatus
		closeStatus erref.NtStatus
	}{
		{0, 0},
		{0, erref.STATUS_ACCESS_DENIED},
		{erref.STATUS_DISK_FULL, erref.STATUS_ACCESS_DENIED},
	}
	share := mountOffsetPeer(t, func(server net.Conn) {
		for _, c := range cases {
			id := serveOpen(server)
			serveResultWrite(server, id, 0, "ab", 0, 0)
			serveResultWrite(server, id, 0, "ab", 1, 0)
			serveResultWrite(server, id, 1, "bc", 1, 0)
			serveResultWrite(server, id, 2, "cd", 2, c.writeStatus)
			serveCloseHandle(server, id, c.closeStatus)
		}
		reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	})
	for _, c := range cases {
		err := share.WriteFile(file, []byte("abcd"), 0666)
		switch {
		case c.writeStatus != 0:
			path, ok := err.(*os.PathError)
			if !ok || path.Op != "write" || path.Path != file {
				t.Fatalf("WriteFile = %v, want write path error", err)
			}
			if cause, ok := path.Err.(*smb.ResponseError); !ok || cause.Code != uint32(c.writeStatus) {
				t.Fatalf("WriteFile cause = %v, want status %#x", path.Err, uint32(c.writeStatus))
			}
		case c.closeStatus != 0:
			if cause := closeCause(t, err); cause != os.ErrPermission {
				t.Fatalf("WriteFile close cause = %v, want permission denied", cause)
			}
		default:
			check(err)
		}
	}
	check(share.Umount())
}

func TestWriteStringWithEmptyReply(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		serveResultWrite(server, id, 5, "é", 0, 0)
		serveResultWrite(server, id, 5, "é", 1, 0)
		serveResultWrite(server, id, 6, "\xa9A", 1, 0)
		serveResultWrite(server, id, 7, "AB", 2, 0)
		serveCloseHandle(server, id, 0)
		serveResultWrite(server, &w.FileId{}, 9, "A", 0, erref.STATUS_INVALID_HANDLE)
		reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	})
	f, err := share.OpenFile(file, os.O_WRONLY, 0)
	check(err)
	_, err = f.Seek(5, io.SeekStart)
	check(err)
	if n, err := f.WriteString("éAB"); n != 4 || err != nil {
		t.Fatalf("WriteString = (%d, %v), want (4, nil)", n, err)
	}
	checkOffsetPosition(t, f, 9)
	check(f.Close())
	if n, err := f.WriteString(""); n != 0 || err != nil {
		t.Fatalf("empty WriteString after close = (%d, %v), want (0, nil)", n, err)
	}
	checkOffsetPosition(t, f, 9)
	n, err := f.WriteString("A")
	path, ok := err.(*os.PathError)
	if n != -1 || !ok || path.Op != "write" || path.Path != file {
		t.Fatalf("WriteString after close = (%d, %v), want -1 and write path error", n, err)
	}
	if cause, ok := path.Err.(*smb.ResponseError); !ok || cause.Code != uint32(erref.STATUS_INVALID_HANDLE) {
		t.Fatalf("WriteString after close cause = %v, want STATUS_INVALID_HANDLE", path.Err)
	}
	checkOffsetPosition(t, f, 8)
	check(share.Umount())
}

func TestStandaloneCopyWithEmptyReplies(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		serveResultRead(server, id, 0, 2, "", 0)
		serveResultRead(server, id, 0, 2, "ab", 0)
		serveResultRead(server, id, 2, 2, "", erref.STATUS_ACCESS_DENIED)
		serveResultWrite(server, id, 2, "cd", 0, 0)
		serveResultWrite(server, id, 2, "cd", 2, 0)
		serveResultWrite(server, id, 4, "ef", 0, erref.STATUS_DISK_FULL)
		serveCloseHandle(server, id, 0)
	})
	f, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	var output bytes.Buffer
	n, err := f.WriteTo(&output)
	path, ok := err.(*os.PathError)
	if n != 2 || !ok || path.Op != "read" || path.Err != os.ErrPermission || output.String() != "ab" {
		t.Fatalf("copy to stream: %d, %v, %q", n, err, output.String())
	}
	checkOffsetPosition(t, f, 2)
	n, err = f.ReadFrom(bytes.NewReader([]byte("cdef")))
	path, ok = err.(*os.PathError)
	if n != 2 || !ok || path.Op != "write" {
		t.Fatalf("copy from stream: %d, %v", n, err)
	}
	if cause, ok := path.Err.(*smb.ResponseError); !ok || cause.Code != uint32(erref.STATUS_DISK_FULL) {
		t.Fatalf("write error: %v", path.Err)
	}
	checkOffsetPosition(t, f, 3)
	check(f.Close())
}

func TestStreamCopyThroughEOF(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		serveResultRead(server, id, 0, 2, "a", 0)
		serveResultRead(server, id, 1, 2, "", 0)
		serveResultRead(server, id, 1, 2, "bc", 0)
		serveResultRead(server, id, 3, 2, "", erref.STATUS_END_OF_FILE)
		serveCloseHandle(server, id, 0)
	})
	f, err := share.Open(file)
	check(err)
	var output bytes.Buffer
	n, err := io.Copy(&output, f)
	if n != 3 || err != nil || output.String() != "abc" {
		t.Fatalf("io.Copy = %d, %v, %q", n, err, output.String())
	}
	checkOffsetPosition(t, f, 3)
	check(f.Close())
}

func TestIndependentStreamCancellation(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		serveResultWrite(server, id, 0, "ab", 2, 0)
		for i := 0; i < 2; i++ {
			serveResultRead(server, id, 0, 2, "ab", 0)
			serveResultRead(server, id, 2, 2, "cd", 0)
		}
		serveCloseHandle(server, id, 0)
	})
	f, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	reader := io.MultiReader(bytes.NewBufferString("ab"), iotest.ErrReader(context.Canceled))
	if n, err := f.ReadFrom(reader); n != 2 || err != context.Canceled {
		t.Fatalf("ReadFrom = %d, %v", n, err)
	}
	checkOffsetPosition(t, f, 2)
	for _, partial := range []int{0, 1} {
		_, err = f.Seek(0, io.SeekStart)
		check(err)
		writer := &canceledStreamWriter{partial: partial}
		n, err := f.WriteTo(writer)
		if n != int64(2+partial) || err != context.Canceled || writer.String() != "abcd"[:2+partial] {
			t.Fatalf("WriteTo = %d, %v, %q", n, err, writer.String())
		}
		checkOffsetPosition(t, f, 4)
	}
	check(f.Close())
}

func TestStandaloneCopyCountAndError(t *testing.T) {
	readError := errors.New("reader failed after producing data")
	readerErrors := []error{readError, io.EOF, errors.New("EOF"), fmt.Errorf("reader stopped: %w", io.EOF)}
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		for i := 0; i < 3; i++ {
			serveResultRead(server, id, 0, 2, "ab", 0)
			serveResultRead(server, id, 2, 2, "cd", 0)
		}
		for range readerErrors {
			serveResultWrite(server, id, 0, "ab", 2, 0)
		}
		serveResultWrite(server, id, 2, "c", 0, erref.STATUS_DISK_FULL)
		serveCloseHandle(server, id, 0)
	})
	f, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	writeError := errors.New("short write")
	for _, failure := range []error{nil, nil, writeError} {
		_, err = f.Seek(0, io.SeekStart)
		check(err)
		var output bytes.Buffer
		n, err := f.WriteTo(resultWriter(func(p []byte) (int, error) {
			if output.Len() == 0 {
				return output.Write(p)
			}
			n, _ := output.Write(p[:1])
			return n, failure
		}))
		expected := failure
		if expected == nil {
			expected = io.ErrShortWrite
		}
		if n != 3 || err != expected || err.Error() != "short write" || output.String() != "abc" {
			t.Fatalf("WriteTo = %d, %v, %q", n, err, output.String())
		}
		checkOffsetPosition(t, f, 4)
		t.Logf("WriteTo: count=%d source=4 destination=%d data=%q error=%q isShortWrite=%t isWriterError=%t",
			n, output.Len(), output.String(), err.Error(), err == io.ErrShortWrite, err == writeError)
	}

	for _, failure := range readerErrors {
		_, err = f.Seek(0, io.SeekStart)
		check(err)
		expected := failure
		if expected == io.EOF {
			expected = nil
		}
		if n, err := f.ReadFrom(iotest.ErrReader(failure)); n != 0 || err != expected {
			t.Fatalf("ReadFrom (empty) = %d, %v, want 0, %v", n, err, expected)
		}
		checkOffsetPosition(t, f, 0)
		calls := 0
		n, err := f.ReadFrom(resultReader(func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				return 0, nil
			}
			return copy(p, "ab"), failure
		}))
		if n != 2 || err != expected || calls != 2 {
			t.Fatalf("ReadFrom = %d, %v after %d reads", n, err, calls)
		}
		checkOffsetPosition(t, f, 2)
		t.Logf("ReadFrom: count=%d position=2 reads=%d error=%v", n, calls, err)
	}

	n, err := f.ReadFrom(resultReader(func(p []byte) (int, error) {
		return copy(p, "c"), readError
	}))
	path, ok := err.(*os.PathError)
	if n != 0 || !ok || path.Op != "write" || path.Path != file {
		t.Fatalf("ReadFrom with failed write = %d, %v", n, err)
	}
	if cause, ok := path.Err.(*smb.ResponseError); !ok || cause.Code != uint32(erref.STATUS_DISK_FULL) {
		t.Fatalf("ReadFrom cause = %v, want STATUS_DISK_FULL", path.Err)
	}
	checkOffsetPosition(t, f, 1)
	t.Log("ReadFrom with failed write: count=0 position=1 write error=STATUS_DISK_FULL")
	check(f.Close())
}

type resultReader func([]byte) (int, error)

func (r resultReader) Read(p []byte) (int, error) { return r(p) }

type resultWriter func([]byte) (int, error)

func (w resultWriter) Write(p []byte) (int, error) { return w(p) }

type canceledStreamWriter struct {
	bytes.Buffer
	partial int
}

func (w *canceledStreamWriter) Write(p []byte) (int, error) {
	if w.Len() == 0 {
		return w.Buffer.Write(p)
	}
	n, _ := w.Buffer.Write(p[:w.partial])
	return n, context.Canceled
}

func TestStandaloneFileReadWithCanceledContext(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) { serveOpen(server) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f, err := share.WithContext(ctx).Open(file)
	check(err)
	cancel()
	if n, err := f.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read = %d, %v", n, err)
	}
	b := []byte{42}
	if n, err := f.Read(b); n != 0 || !isCanceledPath(err, "read") || b[0] != 42 {
		t.Fatalf("canceled read = %d, %v, %v", n, err, b)
	}
	checkOffsetPosition(t, f, 0)
}

func TestStandaloneCopyAfterClose(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		serveCloseHandle(server, id, 0)
		cleared := &w.FileId{}
		serveResultRead(server, cleared, 3, 2, "", erref.STATUS_INVALID_HANDLE)
		serveResultWrite(server, cleared, 3, "ab", 0, erref.STATUS_INVALID_HANDLE)
		target := serveOpen(server)
		packet := receive(server, w.SMB2_IOCTL)
		request := w.IoctlRequestDecoder(packet.Data())
		if request.IsInvalid() || request.CtlCode() != w.FSCTL_SRV_REQUEST_RESUME_KEY || *request.FileId().Decode() != *cleared {
			panic("expected resume key request with a cleared file ID")
		}
		reply(server, packet, 1, erref.STATUS_INVALID_HANDLE, &w.ErrorResponse{})
		serveCloseHandle(server, target, 0)
	})
	f, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	check(f.Close())
	_, err = f.Seek(3, io.SeekStart)
	check(err)
	checkPath := func(n int64, err error, operation string) {
		t.Helper()
		path, ok := err.(*os.PathError)
		if n != 0 || !ok || path.Op != operation || path.Path != file {
			t.Fatalf("copy %s = %d, %v", operation, n, err)
		}
		if status, ok := path.Err.(*smb.ResponseError); !ok || status.Code != uint32(erref.STATUS_INVALID_HANDLE) {
			t.Fatalf("copy %s cause = %v", operation, path.Err)
		}
	}
	n, err := f.WriteTo(io.Discard)
	checkPath(n, err, "read")
	checkOffsetPosition(t, f, 3)
	n, err = f.ReadFrom(bytes.NewBufferString("ab"))
	checkPath(n, err, "write")
	checkOffsetPosition(t, f, 2)
	target, err := share.Create("copy-target.bin")
	check(err)
	n, err = f.WriteTo(target)
	link, ok := err.(*os.LinkError)
	if n != -1 || !ok || link.Op != "copy" || link.Old != file || link.New != "copy-target.bin" {
		t.Fatalf("server copy = %d, %v", n, err)
	}
	if status, ok := link.Err.(*smb.ResponseError); !ok || status.Code != uint32(erref.STATUS_INVALID_HANDLE) {
		t.Fatalf("server copy cause = %v", link.Err)
	}
	check(target.Close())
}

func TestStandaloneCopySameHandle(t *testing.T) {
	const start, end, written = 3, 11, 7
	tests := []struct {
		name         string
		resumeStatus erref.NtStatus
		copyStatus   erref.NtStatus
		count        int64
		position     int64
	}{
		{"server-success", 0, 0, written, end},
		{"server-error", 0, erref.STATUS_NOT_SUPPORTED, -1, end},
		{"buffered-fallback", erref.STATUS_NOT_SUPPORTED, 0, 2, 7},
	}
	for _, direction := range []string{"WriteTo", "ReadFrom"} {
		for _, tc := range tests {
			t.Run(direction+"/"+tc.name, func(t *testing.T) {
				share := mountOffsetPeer(t, func(server net.Conn) {
					id := serveOpen(server)
					packet := receive(server, w.SMB2_IOCTL)
					request := w.IoctlRequestDecoder(packet.Data())
					if request.IsInvalid() || request.CtlCode() != w.FSCTL_SRV_REQUEST_RESUME_KEY || *request.FileId().Decode() != *id {
						panic("expected resume key request on the open handle")
					}
					if tc.resumeStatus != 0 {
						reply(server, packet, 1, tc.resumeStatus, &w.ErrorResponse{})
						serveResultRead(server, id, start, 2, "ab", 0)
						serveResultWrite(server, id, start+2, "ab", 2, 0)
						serveResultRead(server, id, start+4, 2, "", erref.STATUS_END_OF_FILE)
					} else {
						key := make(offsetReply, 28)
						copy(key, bytes.Repeat([]byte{9}, 24))
						reply(server, packet, 1, 0, &w.IoctlResponse{
							CtlCode: request.CtlCode(), FileId: id, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: key,
						})
						packet = receive(server, w.SMB2_QUERY_INFO)
						query := w.QueryInfoRequestDecoder(packet.Data())
						if query.IsInvalid() || query.InfoType() != w.SMB2_0_INFO_FILE || query.FileInfoClass() != w.FileStandardInformation || *query.FileId().Decode() != *id {
							panic("expected FileStandardInformation on the open handle")
						}
						info := make(offsetReply, 24)
						binary.LittleEndian.PutUint64(info[8:], end)
						reply(server, packet, 1, 0, &w.QueryInfoResponse{Output: info})
						packet = receive(server, w.SMB2_IOCTL)
						request = w.IoctlRequestDecoder(packet.Data())
						if request.IsInvalid() || request.CtlCode() != w.FSCTL_SRV_COPYCHUNK || *request.FileId().Decode() != *id || request.InputCount() != 56 {
							panic("expected one COPYCHUNK record on the open handle")
						}
						input := packet[request.InputOffset():][:request.InputCount()]
						u64, u32 := binary.LittleEndian.Uint64, binary.LittleEndian.Uint32
						if !bytes.Equal(input[:24], key[:24]) || u32(input[24:]) != 1 || u64(input[32:]) != start || u64(input[40:]) != end || u32(input[48:]) != end {
							panic(fmt.Sprintf("incorrect same-handle COPYCHUNK input: %x", input))
						}
						if tc.copyStatus != 0 {
							reply(server, packet, 1, tc.copyStatus, &w.ErrorResponse{})
						} else {
							counts := make(offsetReply, 12)
							binary.LittleEndian.PutUint32(counts, 1)
							binary.LittleEndian.PutUint32(counts[4:], written)
							binary.LittleEndian.PutUint32(counts[8:], written)
							reply(server, packet, 1, 0, &w.IoctlResponse{
								CtlCode: request.CtlCode(), FileId: id, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: counts,
							})
						}
					}
					serveCloseHandle(server, id, 0)
				})
				f, err := share.OpenFile(file, os.O_RDWR, 0)
				check(err)
				_, err = f.Seek(start, io.SeekStart)
				check(err)
				var n int64
				if direction == "WriteTo" {
					n, err = f.WriteTo(f)
				} else {
					n, err = f.ReadFrom(f)
				}
				if n != tc.count {
					t.Fatalf("copy = %d, %v; want count %d", n, err, tc.count)
				}
				if tc.copyStatus == 0 {
					check(err)
				} else {
					link, ok := err.(*os.LinkError)
					if !ok || link.Op != "copy" || link.Old != file || link.New != file {
						t.Fatalf("copy error = %v; want a link error naming the open file twice", err)
					}
					if status, ok := link.Err.(*smb.ResponseError); !ok || status.Code != uint32(tc.copyStatus) {
						t.Fatalf("copy error cause = %v; want status %#x", link.Err, uint32(tc.copyStatus))
					}
				}
				checkOffsetPosition(t, f, tc.position)
				check(f.Close())
			})
		}
	}
}

func serveResultRead(server net.Conn, id *w.FileId, offset uint64, length uint32, data string, status erref.NtStatus) {
	packet := receive(server, w.SMB2_READ)
	request := w.ReadRequestDecoder(packet.Data())
	if request.IsInvalid() || *request.FileId().Decode() != *id || request.MinimumCount() != 1 ||
		request.Offset() != offset || request.Length() != length {
		panic(fmt.Sprintf("expected READ of %d bytes at %d on %v", length, offset, id))
	}
	if status == 0 {
		reply(server, packet, 1, 0, &w.ReadResponse{Data: []byte(data)})
	} else {
		reply(server, packet, 1, status, &w.ErrorResponse{})
	}
}

func serveResultWrite(server net.Conn, id *w.FileId, offset uint64, data string, count uint32, status erref.NtStatus) {
	packet := receive(server, w.SMB2_WRITE)
	request := w.WriteRequestDecoder(packet.Data())
	if request.IsInvalid() || *request.FileId().Decode() != *id || request.Offset() != offset ||
		request.Length() != uint32(len(data)) || string(packet[request.DataOffset():][:request.Length()]) != data {
		panic(fmt.Sprintf("expected WRITE of %q at %d on %v", data, offset, id))
	}
	if status == 0 {
		reply(server, packet, 1, 0, &w.WriteResponse{Count: count})
	} else {
		reply(server, packet, 1, status, &w.ErrorResponse{})
	}
}

func TestStandaloneInvalidArguments(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		serveCloseHandle(server, id, 0)
	})
	f, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	checkError := func(err error, op string) {
		t.Helper()
		want := "invalid argument"
		if op != "" {
			want = op + " " + file + ": " + want
		}
		if !errors.Is(err, os.ErrInvalid) || err.Error() != want {
			t.Fatalf("%s: got %v, want %q wrapping os.ErrInvalid", op, err, want)
		}
	}
	_, err = f.Seek(7, io.SeekStart)
	check(err)
	position, err := f.Seek(50, 3)
	checkError(err, "seek")
	if position != -1 {
		t.Fatalf("failed seek returned %d", position)
	}
	checkOffsetPosition(t, f, 7)
	_, err = f.ReadAt(nil, -1)
	checkError(err, "")
	_, err = f.WriteAt(nil, -1)
	checkError(err, "write")
	checkError(f.Truncate(-1), "")
	checkError(share.Truncate(file, -1), "")
	checkError(share.Symlink("C:", "link"), "")
	check(f.Close())
	checkError(f.Close(), "close")
}
