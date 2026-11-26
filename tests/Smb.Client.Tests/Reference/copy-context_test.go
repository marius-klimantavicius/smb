// Run with the file I/O and context deadline fixtures in a disposable go-smb2 v1.1.0 checkout.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestStandaloneCopyContexts(t *testing.T) {
	const sourceName, destinationName = "source.bin", "destination.bin"
	sourceID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	destinationID := &w.FileId{Persistent: [8]byte{3}, Volatile: [8]byte{4}}

	for _, fallback := range []bool{false, true} {
		name := "server"
		if fallback {
			name = "fallback"
		}
		t.Run(name, func(t *testing.T) {
			const batch = 16 * 1024 * 1024
			share, peer := mountCopyContextPeer(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			view := share.WithContext(ctx)
			source := openCopyContextFile(view, peer, sourceName, sourceID)
			destination := openCopyContextFile(view, peer, destinationName, destinationID)
			_, err := destination.Seek(3, io.SeekStart)
			check(err)
			result := beginContextCopy(func() (int64, error) { return destination.ReadFrom(source) })
			resume := receiveCopyIoctl(peer, w.FSCTL_SRV_REQUEST_RESUME_KEY, sourceID)
			if fallback {
				reply(peer, resume, 1, erref.STATUS_NOT_SUPPORTED, &w.ErrorResponse{})
				serveResultRead(peer, sourceID, 0, 2, "ab", 0)
				serveResultWrite(peer, destinationID, 3, "ab", 2, 0)
				pending := receive(peer, w.SMB2_READ)
				cancel()
				got := <-result
				assertCopyContext(t, got, 2, "read", sourceName, context.Canceled)
				checkOffsetPosition(t, source, 2)
				checkOffsetPosition(t, destination, 5)
				reply(peer, pending, 1, 0, &w.ReadResponse{Data: []byte("cd")})
			} else {
				reply(peer, resume, 1, 0, &w.IoctlResponse{CtlCode: w.FSCTL_SRV_REQUEST_RESUME_KEY,
					FileId: sourceID, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: make(offsetReply, 28)})
				info := make(offsetReply, 24)
				binary.LittleEndian.PutUint64(info[8:], batch+1)
				reply(peer, receive(peer, w.SMB2_QUERY_INFO), 1, 0, &w.QueryInfoResponse{Output: info})
				first := receiveCopyIoctl(peer, w.FSCTL_SRV_COPYCHUNK, destinationID)
				counts := make(offsetReply, 12)
				binary.LittleEndian.PutUint32(counts, 16)
				binary.LittleEndian.PutUint32(counts[4:], 1024*1024)
				binary.LittleEndian.PutUint32(counts[8:], batch)
				reply(peer, first, 1, 0, &w.IoctlResponse{CtlCode: w.FSCTL_SRV_COPYCHUNK,
					FileId: destinationID, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: counts})
				pending := receiveCopyIoctl(peer, w.FSCTL_SRV_COPYCHUNK, destinationID)
				cancel()
				got := <-result
				var link *os.LinkError
				if got.count != -1 || !errors.As(got.err, &link) || link.Op != "copy" ||
					link.Old != sourceName || link.New != destinationName {
					t.Fatalf("server copy = %d, %v, want -1 and copy link error", got.count, got.err)
				}
				assertContextError(t, link.Err, false, "")
				checkOffsetPosition(t, source, batch+1)
				checkOffsetPosition(t, destination, 3)
				reply(peer, pending, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
			}
			finishCopyContextPeer(share, peer)
		})
	}

	for _, expireDestination := range []bool{false, true} {
		name := "source-deadline"
		if expireDestination {
			name = "destination-deadline"
		}
		t.Run(name, func(t *testing.T) {
			share, peer := mountCopyContextPeer(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			sourceView, destinationView := share.WithContext(ctx), share
			if expireDestination {
				sourceView, destinationView = destinationView, sourceView
			}
			source := openCopyContextFile(sourceView, peer, sourceName, sourceID)
			destination := openCopyContextFile(destinationView, peer, destinationName, destinationID)
			result := beginContextCopy(func() (int64, error) { return source.WriteTo(destination) })
			read := receive(peer, w.SMB2_READ)
			if expireDestination {
				<-ctx.Done()
			}
			reply(peer, read, 1, 0, &w.ReadResponse{Data: []byte("ab")})
			if expireDestination {
				assertCopyContext(t, <-result, 0, "write", destinationName, context.DeadlineExceeded)
				checkOffsetPosition(t, destination, -1)
			} else {
				write := receive(peer, w.SMB2_WRITE)
				<-ctx.Done()
				reply(peer, write, 1, 0, &w.WriteResponse{Count: 2})
				assertCopyContext(t, <-result, 2, "read", sourceName, context.DeadlineExceeded)
				checkOffsetPosition(t, destination, 2)
			}
			checkOffsetPosition(t, source, 2)
			finishCopyContextPeer(share, peer)
		})
	}

	t.Run("ordinary-reader", func(t *testing.T) {
		share, peer := mountCopyContextPeer(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		destination := openCopyContextFile(share.WithContext(ctx), peer, destinationName, destinationID)
		result := beginContextCopy(func() (int64, error) { return destination.ReadFrom(bytes.NewBufferString("abcd")) })
		serveResultWrite(peer, destinationID, 0, "ab", 2, 0)
		serveResultWrite(peer, destinationID, 2, "cd", 1, 0)
		pending := receive(peer, w.SMB2_WRITE)
		cancel()
		assertCopyContext(t, <-result, 2, "write", destinationName, context.Canceled)
		checkOffsetPosition(t, destination, 1)
		reply(peer, pending, 1, 0, &w.WriteResponse{Count: 1})
		if n, err := destination.ReadFrom(bytes.NewReader(nil)); n != 0 || err != nil {
			t.Fatalf("empty copy into canceled destination = %d, %v", n, err)
		}
		finishCopyContextPeer(share, peer)
	})

	t.Run("ordinary-writer", func(t *testing.T) {
		share, peer := mountCopyContextPeer(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		source := openCopyContextFile(share.WithContext(ctx), peer, sourceName, sourceID)
		output := &cancelingCopyWriter{cancel: cancel}
		result := beginContextCopy(func() (int64, error) { return source.WriteTo(output) })
		serveResultRead(peer, sourceID, 0, 2, "ab", 0)
		assertCopyContext(t, <-result, 2, "read", sourceName, context.Canceled)
		checkOffsetPosition(t, source, 2)
		if output.String() != "ab" {
			t.Fatalf("copy output = %q, want ab", output.String())
		}
		finishCopyContextPeer(share, peer)
	})
}

func TestStandaloneCrossConnectionCopy(t *testing.T) {
	const sourceData = "--abcdefghijklm"
	sourceID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	destinationID := &w.FileId{Persistent: [8]byte{3}, Volatile: [8]byte{4}}
	leftShare, left := mountCopyPeer(t, 5, 7)
	rightShare, right := mountCopyPeer(t, 4, 3)

	copyBetween := func(t *testing.T, sourceShare *smb.Share, reader net.Conn, destinationShare *smb.Share, writer net.Conn, readFrom bool) {
		source := openCopyContextFile(sourceShare, reader, "source.bin", sourceID)
		destination := openCopyContextFile(destinationShare, writer, "destination.bin", destinationID)
		_, err := source.Seek(2, io.SeekStart)
		check(err)
		_, err = destination.Seek(3, io.SeekStart)
		check(err)
		result := beginContextCopy(func() (int64, error) {
			if readFrom {
				return destination.ReadFrom(source)
			}
			return source.WriteTo(destination)
		})
		read := func(offset int, size uint32) {
			if offset == len(sourceData) {
				serveResultRead(reader, sourceID, uint64(offset), size, "", erref.STATUS_END_OF_FILE)
				return
			}
			end := offset + int(size)
			if end > len(sourceData) {
				end = len(sourceData)
			}
			serveResultRead(reader, sourceID, uint64(offset), size, sourceData[offset:end], 0)
		}
		write := func(offset uint64, data string) {
			serveResultWrite(writer, destinationID, offset, data, uint32(len(data)), 0)
		}

		if readFrom {
			read(2, 4)
			read(6, 3)
			write(3, "abcdefg")
			read(9, 4)
			read(13, 3) // Two bytes remain.
			write(10, "hijklm")
			read(15, 4)
		} else {
			read(2, 5)
			write(3, "abc")
			write(6, "de")
			read(7, 5)
			write(8, "fgh")
			write(11, "ij")
			read(12, 5) // Three bytes remain.
			write(13, "klm")
			read(15, 5)
		}

		got := <-result
		if got.count != 13 || got.err != nil {
			t.Fatalf("copy = %d, %v, want 13 bytes and no error", got.count, got.err)
		}
		checkOffsetPosition(t, source, 15)
		checkOffsetPosition(t, destination, 16)
		go serveCloseHandle(reader, sourceID, 0)
		check(source.Close())
		go serveCloseHandle(writer, destinationID, 0)
		check(destination.Close())
	}

	t.Run("write-to", func(t *testing.T) { copyBetween(t, leftShare, left, rightShare, right, false) })
	t.Run("read-from", func(t *testing.T) { copyBetween(t, rightShare, right, leftShare, left, true) })
}

func mountCopyContextPeer(t *testing.T) (*smb.Share, net.Conn) {
	t.Helper()
	return mountCopyPeer(t, 2, 2)
}

func mountCopyPeer(t *testing.T, readLimit, writeLimit uint32) (*smb.Share, net.Conn) {
	t.Helper()
	client, peer := deadlinePair(t)
	go handshakeWithIOLimits(peer, readLimit, writeLimit)
	dialer := deadlineDialer()
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	return share, peer
}

func openCopyContextFile(share *smb.Share, peer net.Conn, name string, id *w.FileId) *smb.File {
	now := &w.Filetime{}
	go func() {
		reply(peer, receive(peer, w.SMB2_CREATE), 1, 0, &w.CreateResponse{FileId: id,
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now})
	}()
	file, err := share.OpenFile(name, os.O_RDWR, 0)
	check(err)
	return file
}

func finishCopyContextPeer(share *smb.Share, peer net.Conn) {
	go func() {
		serveClose(peer, 0)
		reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	}()
	file, err := share.Open("retry.bin")
	check(err)
	check(file.Close())
	check(share.Umount())
}

func receiveCopyIoctl(peer net.Conn, code uint32, id *w.FileId) w.PacketCodec {
	packet := receive(peer, w.SMB2_IOCTL)
	request := w.IoctlRequestDecoder(packet.Data())
	if request.IsInvalid() || request.CtlCode() != code || *request.FileId().Decode() != *id {
		panic("unexpected copy IOCTL request")
	}
	return packet
}

type contextCopyResult struct {
	count int64
	err   error
}

func beginContextCopy(copy func() (int64, error)) <-chan contextCopyResult {
	result := make(chan contextCopyResult, 1)
	go func() {
		n, err := copy()
		result <- contextCopyResult{n, err}
	}()
	return result
}

func assertCopyContext(t *testing.T, got contextCopyResult, count int64, op, name string, cause error) {
	t.Helper()
	var path *os.PathError
	if got.count != count || !errors.As(got.err, &path) || path.Op != op || path.Path != name {
		t.Fatalf("copy = %d, %v, want %d and %s path error for %s", got.count, got.err, count, op, name)
	}
	assertContextError(t, path.Err, cause == context.DeadlineExceeded, "")
}

type cancelingCopyWriter struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (w *cancelingCopyWriter) Write(p []byte) (int, error) {
	w.cancel()
	return w.Buffer.Write(p)
}
