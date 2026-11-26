// Run alongside the file I/O and context deadline fixtures in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestStandaloneCopyDuringSeek(t *testing.T) {
	t.Run("small", func(t *testing.T) { checkStandaloneCopyDuringSeek(t, 2, 3) })
	t.Run("crosses_4GiB", func(t *testing.T) { checkStandaloneCopyDuringSeek(t, 0, (1<<32)-2) })
}

func checkStandaloneCopyDuringSeek(t *testing.T, sourceStart, targetStart int64) {
	const sourceEnd, targetSeekStep = 7, 10
	targetDuringLength := targetStart + targetSeekStep
	targetDuringCopy := targetDuringLength + targetSeekStep
	sourceID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	destinationID := &w.FileId{Persistent: [8]byte{3}, Volatile: [8]byte{4}}
	for _, direction := range []string{"WriteTo", "ReadFrom"} {
		t.Run(direction, func(t *testing.T) {
			// The pipe synchronizes the seeks with the client's offset read in both directions.
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			deadline := time.Now().Add(5 * time.Second)
			check(client.SetDeadline(deadline))
			check(peer.SetDeadline(deadline))
			go handshake(peer)
			dialer := deadlineDialer()
			session, err := dialer.Dial(client)
			check(err)
			share, err := session.Mount("fixture")
			check(err)
			destination := openCopyContextFile(share, peer, "destination.bin", destinationID)
			source := openCopyContextFile(share, peer, "source.bin", sourceID)
			if got, err := source.Seek(sourceStart, io.SeekStart); got != sourceStart || err != nil {
				t.Fatalf("source seek = %d, %v; want %d", got, err, sourceStart)
			}
			seekDestination := func(offset int64, whence int, want int64) {
				t.Helper()
				if got, err := destination.Seek(offset, whence); got != want || err != nil {
					t.Fatalf("destination seek = %d, %v; want %d", got, err, want)
				}
			}
			seekDestination(targetStart, io.SeekStart, targetStart)

			result := beginContextCopy(func() (int64, error) {
				if direction == "WriteTo" {
					return source.WriteTo(destination)
				}
				return destination.ReadFrom(source)
			})
			resume := receiveCopyIoctl(peer, w.FSCTL_SRV_REQUEST_RESUME_KEY, sourceID)
			key := make(offsetReply, 28)
			copy(key, bytes.Repeat([]byte{9}, 24))
			reply(peer, resume, 1, 0, &w.IoctlResponse{CtlCode: w.FSCTL_SRV_REQUEST_RESUME_KEY,
				FileId: sourceID, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: key})

			length := receive(peer, w.SMB2_QUERY_INFO)
			query := w.QueryInfoRequestDecoder(length.Data())
			if query.IsInvalid() || *query.FileId().Decode() != *sourceID ||
				query.InfoType() != w.SMB2_0_INFO_FILE || query.FileInfoClass() != w.FileStandardInformation {
				t.Fatal("expected FileStandardInformation on the source handle")
			}
			checkCopySourceLocked(t, source)
			seekDestination(targetSeekStep, io.SeekCurrent, targetDuringLength)
			info := make(offsetReply, 24)
			le := binary.LittleEndian
			le.PutUint64(info[8:], sourceEnd)
			reply(peer, length, 1, 0, &w.QueryInfoResponse{Output: info})

			chunk := receiveCopyIoctl(peer, w.FSCTL_SRV_COPYCHUNK, destinationID)
			request := w.IoctlRequestDecoder(chunk.Data())
			input := chunk[request.InputOffset():][:request.InputCount()]
			if len(input) != 56 || !bytes.Equal(input[:24], key[:24]) || le.Uint32(input[24:]) != 1 ||
				le.Uint64(input[32:]) != uint64(sourceStart) || le.Uint64(input[40:]) != uint64(targetDuringLength) ||
				le.Uint32(input[48:]) != sourceEnd {
				t.Fatalf("unexpected COPYCHUNK input: %x", input)
			}
			checkCopySourceLocked(t, source)
			seekDestination(targetSeekStep, io.SeekCurrent, targetDuringCopy)
			counts := make(offsetReply, 12)
			le.PutUint32(counts, 1)
			le.PutUint32(counts[4:], sourceEnd)
			le.PutUint32(counts[8:], sourceEnd)
			reply(peer, chunk, 1, 0, &w.IoctlResponse{CtlCode: w.FSCTL_SRV_COPYCHUNK,
				FileId: destinationID, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: counts})

			if got := <-result; got.count != sourceEnd || got.err != nil {
				t.Fatalf("copy = %d, %v; want %d bytes", got.count, got.err, sourceEnd)
			}
			checkOffsetPosition(t, source, sourceEnd)
			checkOffsetPosition(t, destination, targetDuringCopy)
			go func() {
				serveCloseHandle(peer, sourceID, 0)
				serveCloseHandle(peer, destinationID, 0)
				reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
				reply(peer, receive(peer, w.SMB2_LOGOFF), 1, 0, &w.LogoffResponse{})
			}()
			check(source.Close())
			check(destination.Close())
			check(share.Umount())
			check(session.Logoff())
		})
	}
}

func checkCopySourceLocked(t *testing.T, source *smb.File) {
	t.Helper()
	// Probe the pinned source mutex while the reply is held, without timing a blocked seek.
	mutex := (*sync.Mutex)(reflect.ValueOf(source).Elem().FieldByName("m").Addr().UnsafePointer())
	if mutex.TryLock() {
		mutex.Unlock()
		t.Fatal("the copy did not hold the source position mutex")
	}
}
