// Run alongside generate-read-file.go, file-close_test.go, and file-metadata-after-close_test.go in go-smb2 v1.1.0.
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

func TestFileSeekAndSyncAfterClose(t *testing.T) {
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
		id := serveOpen(server)
		serveSeekEnd(server, *id, 12, 0)
		serveSeekEnd(server, *id, 14, 0)
		serveSync(server, *id, 0)
		serveCloseHandle(server, id, 0)

		zero := w.FileId{}
		serveSeekEnd(server, zero, 0, erref.STATUS_INVALID_HANDLE)
		serveSeekEnd(server, zero, 24, 0)
		serveSync(server, zero, 0)
		serveSync(server, zero, erref.STATUS_FILE_CLOSED)
		serveOpen(server)
		reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	}()

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opened, err := share.WithContext(ctx).Open(file)
	check(err)
	seek := func(offset int64, origin int, want int64) {
		t.Helper()
		if position, err := opened.Seek(offset, origin); position != want || err != nil {
			t.Fatalf("seek(%d, %d) = %d, %v, want %d", offset, origin, position, err, want)
		}
	}

	seek(-2, io.SeekEnd, 10)
	seek(-16, io.SeekEnd, -2)
	if n, err := opened.Read(make([]byte, 1)); n != -1 || !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("read after seeking before the beginning = %d, %v", n, err)
	}
	seek(0, io.SeekCurrent, -3)
	check(opened.Sync())
	check(opened.Close())
	seek(5, io.SeekStart, 5)
	seek(-2, io.SeekCurrent, 3)
	position, err := opened.Seek(-2, io.SeekEnd)
	checkClosedMetadataError(t, "seek", err, erref.STATUS_INVALID_HANDLE)
	if position != -1 {
		t.Fatalf("failed seek returned %d, want -1", position)
	}
	seek(0, io.SeekCurrent, 3)
	seek(-2, io.SeekEnd, 22)
	check(opened.Sync())
	checkClosedMetadataError(t, "sync", opened.Sync(), erref.STATUS_FILE_CLOSED)
	seek(0, io.SeekCurrent, 22)

	live, err := share.WithContext(ctx).Open(file)
	check(err)
	cancel()
	if position, err := live.Seek(5, io.SeekStart); position != 5 || err != nil {
		t.Fatalf("canceled local seek from start = %d, %v", position, err)
	}
	if position, err := live.Seek(-7, io.SeekCurrent); position != -2 || err != nil {
		t.Fatalf("canceled local seek from current = %d, %v", position, err)
	}
	if position, err := live.Seek(1, 3); position != -1 || !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("canceled invalid origin = %d, %v", position, err)
	}
	if n, err := live.Read(make([]byte, 1)); n != -1 || !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("read at negative position = %d, %v", n, err)
	}
	if position, err := live.Seek(0, io.SeekEnd); position != -1 || !isCanceledPath(err, "seek") {
		t.Fatalf("canceled end-relative seek on open handle = %d, %v", position, err)
	}
	if position, err := live.Seek(0, io.SeekCurrent); position != -3 || err != nil {
		t.Fatalf("position after failed read and end-relative seek = %d, %v", position, err)
	}
	position, err = opened.Seek(0, io.SeekEnd)
	if position != -1 || !isCanceledPath(err, "seek") {
		t.Fatalf("canceled seek = %d, %v", position, err)
	}
	if err := opened.Sync(); !isCanceledPath(err, "sync") {
		t.Fatalf("canceled sync = %v", err)
	}
	seek(0, io.SeekCurrent, 22)
	check(share.Umount())
	<-done
}

func serveSeekEnd(conn net.Conn, id w.FileId, length uint64, status erref.NtStatus) {
	packet := receive(conn, w.SMB2_QUERY_INFO)
	query := w.QueryInfoRequestDecoder(packet.Data())
	if query.IsInvalid() || *query.FileId().Decode() != id || query.InfoType() != w.SMB2_0_INFO_FILE ||
		query.FileInfoClass() != w.FileStandardInformation || query.OutputBufferLength() != 24 ||
		query.InputBufferLength() != 0 || query.InputBufferOffset() != 0 || query.AdditionalInformation() != 0 ||
		query.Flags() != 0 {
		panic("unexpected end-relative QUERY_INFO request")
	}
	if status != 0 {
		reply(conn, packet, 1, status, &w.ErrorResponse{})
		return
	}
	info := make(closedMetadataPayload, 24)
	binary.LittleEndian.PutUint64(info[8:], length)
	reply(conn, packet, 1, 0, &w.QueryInfoResponse{Output: info})
}

func serveSync(conn net.Conn, id w.FileId, status erref.NtStatus) {
	packet := receive(conn, w.SMB2_FLUSH)
	body := packet.Data()
	flush := w.FlushRequestDecoder(body)
	if flush.IsInvalid() || *flush.FileId().Decode() != id || len(body) != 24 ||
		!bytes.Equal(body[2:8], make([]byte, 6)) {
		panic("unexpected FLUSH request")
	}
	if status != 0 {
		reply(conn, packet, 1, status, &w.ErrorResponse{})
		return
	}
	reply(conn, packet, 1, 0, &w.FlushResponse{})
}
