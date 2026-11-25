// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

const (
	boundaryStart       = math.MaxInt64 - 1
	firstUnsignedOffset = 1 << 63
	boundaryData        = "abc"
)

func TestFileOffsetBoundary(t *testing.T) {
	share := mountOffsetPeer(t, func(server net.Conn) {
		id := serveOpen(server)
		for i := 0; i < 2; i++ {
			serveOffsetRead(server, id, boundaryStart, "ab")
			serveOffsetRead(server, id, firstUnsignedOffset, "c")
			serveOffsetWrite(server, id, boundaryStart, "ab")
			serveOffsetWrite(server, id, firstUnsignedOffset, "c")
		}
		serveOffsetRead(server, id, boundaryStart, "ab")
		serveOffsetWrite(server, id, boundaryStart, "ab")
		serveCloseHandle(server, id, 0)
	})
	opened, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	seek := func(offset int64) {
		_, err := opened.Seek(offset, io.SeekStart)
		check(err)
	}
	position := func(want int64) { checkOffsetPosition(t, opened, want) }
	read := func(n int, err error, data []byte) {
		t.Helper()
		if n != len(boundaryData) || err != nil || string(data) != boundaryData {
			t.Fatalf("read = %d, %v, %q", n, err, data)
		}
	}
	write := func(n int, err error) {
		t.Helper()
		if n != len(boundaryData) || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
	}
	badStart := func(n int64, err error, operation string, wantCount int64, wantPosition int64) {
		t.Helper()
		path, ok := err.(*os.PathError)
		if n != wantCount || !ok || path.Op != operation || path.Path != file || path.Err != os.ErrInvalid {
			t.Fatalf("%s from a negative offset = %d, %v", operation, n, err)
		}
		position(wantPosition)
	}

	seek(7)
	buffer := make([]byte, len(boundaryData))
	n, err := opened.ReadAt(buffer, boundaryStart)
	read(n, err, buffer)
	position(7)
	write(opened.WriteAt([]byte(boundaryData), boundaryStart))
	position(7)
	if n, err := opened.ReadAt(nil, -1); n != -1 || err != os.ErrInvalid {
		t.Fatalf("ReadAt from a negative offset = %d, %v", n, err)
	}
	n, err = opened.WriteAt(nil, -1)
	badStart(int64(n), err, "write", -1, 7)

	seek(boundaryStart)
	buffer = make([]byte, len(boundaryData))
	n, err = opened.Read(buffer)
	read(n, err, buffer)
	position(math.MinInt64 + 1)
	n, err = opened.Read(buffer)
	badStart(int64(n), err, "read", -1, math.MinInt64)
	seek(boundaryStart)
	write(opened.WriteString(boundaryData))
	position(math.MinInt64 + 1)
	n, err = opened.Write([]byte(boundaryData))
	badStart(int64(n), err, "write", -1, math.MinInt64)

	seek(boundaryStart)
	var output bytes.Buffer
	copied, err := opened.WriteTo(&output)
	badStart(copied, err, "read", 2, math.MaxInt64)
	if output.String() != "ab" {
		t.Fatalf("buffered copy output = %q", output.String())
	}
	seek(boundaryStart)
	copied, err = opened.ReadFrom(bytes.NewBufferString(boundaryData))
	badStart(copied, err, "write", 2, math.MaxInt64)
	check(opened.Close())
	t.Log("Positional and sequential I/O sent offsets 0x7ffffffffffffffe and 0x8000000000000000. Buffered copies stopped after two bytes when the next operation began at a negative position.")
}

func TestServerCopyOffsetBoundary(t *testing.T) {
	const chunk = 1024 * 1024
	share := mountOffsetPeer(t, func(server net.Conn) {
		source := serveOpen(server)
		target := &w.FileId{Persistent: [8]byte{3}, Volatile: [8]byte{4}}
		now := &w.Filetime{}
		reply(server, receive(server, w.SMB2_CREATE), 1, 0, &w.CreateResponse{
			FileId: target, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})

		request := receive(server, w.SMB2_IOCTL)
		ioctl := w.IoctlRequestDecoder(request.Data())
		if ioctl.IsInvalid() || ioctl.CtlCode() != w.FSCTL_SRV_REQUEST_RESUME_KEY || *ioctl.FileId().Decode() != *source {
			panic("expected resume key request on source handle")
		}
		key := make(offsetReply, 28)
		copy(key, bytes.Repeat([]byte{9}, 24))
		reply(server, request, 1, 0, &w.IoctlResponse{
			CtlCode: ioctl.CtlCode(), FileId: source, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: key,
		})

		info := make(offsetReply, 24)
		binary.LittleEndian.PutUint64(info[8:], chunk+1)
		reply(server, receive(server, w.SMB2_QUERY_INFO), 1, 0, &w.QueryInfoResponse{Output: info})

		request = receive(server, w.SMB2_IOCTL)
		ioctl = w.IoctlRequestDecoder(request.Data())
		if ioctl.IsInvalid() || ioctl.CtlCode() != w.FSCTL_SRV_COPYCHUNK || *ioctl.FileId().Decode() != *target || ioctl.InputCount() != 80 {
			panic("expected two COPYCHUNK records on destination handle")
		}
		input := request[ioctl.InputOffset():][:ioctl.InputCount()]
		u64, u32 := binary.LittleEndian.Uint64, binary.LittleEndian.Uint32
		if !bytes.Equal(input[:24], key[:24]) || u32(input[24:]) != 2 ||
			u64(input[32:]) != math.MaxInt64 || u64(input[40:]) != boundaryStart || u32(input[48:]) != chunk ||
			u64(input[56:]) != firstUnsignedOffset+chunk-1 || u64(input[64:]) != firstUnsignedOffset+chunk-2 || u32(input[72:]) != 1 {
			panic(fmt.Sprintf("incorrect COPYCHUNK input: %x", input))
		}
		counts := make(offsetReply, 12)
		binary.LittleEndian.PutUint32(counts, 2)
		binary.LittleEndian.PutUint32(counts[4:], 1)
		binary.LittleEndian.PutUint32(counts[8:], chunk+1)
		reply(server, request, 1, 0, &w.IoctlResponse{
			CtlCode: ioctl.CtlCode(), FileId: target, Flags: w.SMB2_0_IOCTL_IS_FSCTL, Input: offsetReply{}, Output: counts,
		})
		serveCloseHandle(server, target, 0)
		serveCloseHandle(server, source, 0)
	})
	source, err := share.Open(file)
	check(err)
	target, err := share.Create("boundary-target.bin")
	check(err)
	_, err = source.Seek(math.MaxInt64, io.SeekStart)
	check(err)
	_, err = target.Seek(boundaryStart, io.SeekStart)
	check(err)
	if n, err := source.WriteTo(target); n != chunk+1 || err != nil {
		t.Fatalf("server copy = %d, %v", n, err)
	}
	checkOffsetPosition(t, source, chunk+1)
	checkOffsetPosition(t, target, boundaryStart)
	check(target.Close())
	check(source.Close())
	t.Log("Server-side copy sent both second-chunk offsets with the high bit set and advanced the source position to its reported EOF.")
}

func mountOffsetPeer(t *testing.T, serve func(net.Conn)) *smb.Share {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	go func() {
		handshakeWithIOLimit(server, 2)
		serve(server)
	}()
	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	return share
}

func serveOffsetRead(server net.Conn, id *w.FileId, offset uint64, data string) {
	packet := receive(server, w.SMB2_READ)
	request := w.ReadRequestDecoder(packet.Data())
	if request.IsInvalid() || *request.FileId().Decode() != *id || request.MinimumCount() != 1 ||
		request.Offset() != offset || request.Length() != uint32(len(data)) {
		panic(fmt.Sprintf("expected READ of %d bytes at %#x", len(data), offset))
	}
	reply(server, packet, 1, 0, &w.ReadResponse{Data: []byte(data)})
}

func serveOffsetWrite(server net.Conn, id *w.FileId, offset uint64, data string) {
	packet := receive(server, w.SMB2_WRITE)
	request := w.WriteRequestDecoder(packet.Data())
	if request.IsInvalid() || *request.FileId().Decode() != *id || request.Offset() != offset ||
		request.Length() != uint32(len(data)) || string(packet[request.DataOffset():][:request.Length()]) != data {
		panic(fmt.Sprintf("expected WRITE of %q at %#x", data, offset))
	}
	reply(server, packet, 1, 0, &w.WriteResponse{Count: uint32(len(data))})
}

func checkOffsetPosition(t *testing.T, opened *smb.File, want int64) {
	t.Helper()
	if pos, err := opened.Seek(0, io.SeekCurrent); pos != want || err != nil {
		t.Fatalf("position = %d, %v. Want %d", pos, err, want)
	}
}

type offsetReply []byte

func (r offsetReply) Size() int       { return len(r) }
func (r offsetReply) Encode(p []byte) { copy(p, r) }
