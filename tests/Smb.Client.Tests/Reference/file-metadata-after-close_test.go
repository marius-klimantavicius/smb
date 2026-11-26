// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestFileMetadataAndCopyWaitingForCredit(t *testing.T) {
	// The pinned module declares Go 1.12. Synctest needs the current timer behavior.
	t.Setenv("GODEBUG", "asynctimerchan=0")
	for _, operation := range []string{"stat", "truncate", "copy", "sync"} {
		for _, closeCase := range []struct {
			name   string
			status erref.NtStatus
		}{{"successful close", 0}, {"denied close", erref.STATUS_ACCESS_DENIED}} {
			t.Run(operation+"/"+closeCase.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					checkFileRequestWaitingForCredit(t, operation, closeCase.status)
				})
			})
		}
	}
}

func checkFileRequestWaitingForCredit(t *testing.T, operation string, closeStatus erref.NtStatus) {
	const destinationName = "destination.bin"
	const size = 7
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(peer.SetDeadline(deadline))
	id := w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	destinationID := w.FileId{Persistent: [8]byte{3}, Volatile: [8]byte{4}}
	now := &w.Filetime{}
	go func() {
		handshake(peer)
		serveOpen(peer)
		if operation == "copy" {
			reply(peer, receive(peer, w.SMB2_CREATE), 1, 0, &w.CreateResponse{
				FileId: &destinationID, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
		}
	}()
	d := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := d.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	opened, err := share.OpenFile(file, os.O_RDWR, 0)
	check(err)
	var destination *smb.File
	if operation == "copy" {
		destination, err = share.OpenFile(destinationName, os.O_RDWR, 0)
		check(err)
	}

	reading := make(chan error, 1)
	go func() {
		_, err := opened.ReadAt(make([]byte, 2), 0)
		reading <- err
	}()
	held := receiveFileCloseRead(peer, 0, id)
	type result struct {
		stat os.FileInfo
		n    int64
		err  error
	}
	pending := make(chan result, 1)
	go func() {
		var r result
		switch operation {
		case "stat":
			r.stat, r.err = opened.Stat()
		case "truncate":
			r.err = opened.Truncate(9)
		case "copy":
			r.n, r.err = opened.WriteTo(destination)
		case "sync":
			r.err = opened.Sync()
		}
		pending <- r
	}()
	// Wait for the operation to block with the sole credit still held by READ.
	synctest.Wait()
	select {
	case r := <-pending:
		t.Fatalf("%s completed before READ released its credit: %+v", operation, r)
	default:
	}
	closed := make(chan error, 1)
	go func() { closed <- opened.Close() }()
	closePacket := receive(peer, w.SMB2_CLOSE)
	closeRequest := w.CloseRequestDecoder(closePacket.Data())
	if closeRequest.IsInvalid() || *closeRequest.FileId().Decode() != id {
		t.Fatal("CLOSE did not use the open file ID")
	}
	var closeBody w.Packet = &w.ErrorResponse{}
	wantID, wantStatus := id, erref.NtStatus(0)
	if closeStatus == 0 {
		closeBody = &w.CloseResponse{CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now}
		wantID, wantStatus = w.FileId{}, erref.STATUS_INVALID_HANDLE
	}
	reply(peer, closePacket, 0, closeStatus, closeBody)
	if err := <-closed; closeStatus == 0 {
		check(err)
	} else {
		var path *os.PathError
		if !errors.As(err, &path) || path.Op != "close" || path.Path != file || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("denied CLOSE returned %v", err)
		}
	}
	reply(peer, held, 1, 0, &w.ReadResponse{Data: []byte{1, 2}})
	check(<-reading)

	le := binary.LittleEndian
	var packet w.PacketCodec
	var response w.Packet
	key := make(closedMetadataPayload, 28)
	copy(key, bytes.Repeat([]byte{9}, 24))
	switch operation {
	case "sync":
		packet = receive(peer, w.SMB2_FLUSH)
		flush := w.FlushRequestDecoder(packet.Data())
		if flush.IsInvalid() || *flush.FileId().Decode() != id {
			t.Fatal("FLUSH did not keep the file ID captured before the credit wait")
		}
		response = &w.FlushResponse{}
	case "stat":
		packet = receive(peer, w.SMB2_QUERY_INFO)
		query := w.QueryInfoRequestDecoder(packet.Data())
		if query.IsInvalid() || *query.FileId().Decode() != wantID || query.InfoType() != w.SMB2_0_INFO_FILE ||
			query.FileInfoClass() != w.FileAllInformation || query.OutputBufferLength() != 1024*1024 ||
			query.InputBufferLength() != 0 || query.AdditionalInformation() != 0 || query.Flags() != 0 {
			t.Fatalf("unexpected QUERY_INFO request with file ID %v", *query.FileId().Decode())
		}
		all := make(closedMetadataPayload, 100)
		le.PutUint64(all[48:], size)
		response = &w.QueryInfoResponse{Output: all}
	case "truncate":
		packet = receive(peer, w.SMB2_SET_INFO)
		set := w.SetInfoRequestDecoder(packet.Data())
		if set.IsInvalid() || *set.FileId().Decode() != wantID || set.InfoType() != w.SMB2_0_INFO_FILE ||
			set.FileInfoClass() != w.FileEndOfFileInformation || set.AdditionalInformation() != 0 ||
			set.BufferLength() != 8 || le.Uint64(packet[set.BufferOffset():]) != 9 {
			t.Fatalf("unexpected SET_INFO request with file ID %v", *set.FileId().Decode())
		}
		response = &w.SetInfoResponse{}
	case "copy":
		packet = receive(peer, w.SMB2_IOCTL)
		resume := w.IoctlRequestDecoder(packet.Data())
		if resume.IsInvalid() || *resume.FileId().Decode() != wantID || resume.CtlCode() != w.FSCTL_SRV_REQUEST_RESUME_KEY ||
			resume.Flags() != w.SMB2_0_IOCTL_IS_FSCTL || resume.InputCount() != 0 || resume.MaxInputResponse() != 0 ||
			resume.OutputCount() != 0 || resume.MaxOutputResponse() != 32 {
			t.Fatalf("unexpected resume-key IOCTL with file ID %v", *resume.FileId().Decode())
		}
		response = &w.IoctlResponse{CtlCode: resume.CtlCode(), FileId: &wantID, Input: closedMetadataPayload{}, Output: key}
	}
	if packet.CreditCharge() != 1 {
		t.Fatalf("%s used %d credits, want 1", operation, packet.CreditCharge())
	}
	if wantStatus != 0 {
		response = &w.ErrorResponse{}
	}
	reply(peer, packet, 1, wantStatus, response)
	if operation == "copy" && wantStatus == 0 {
		completeCreditTimeCopy(t, peer, id, destinationID, key[:24], size)
	}
	r := <-pending
	if wantStatus != 0 && operation == "copy" {
		var link *os.LinkError
		var cause *smb.ResponseError
		if r.n != -1 || !errors.As(r.err, &link) || link.Op != "copy" || link.Old != file || link.New != destinationName ||
			!errors.As(r.err, &cause) || cause.Code != uint32(wantStatus) {
			t.Fatalf("copy returned %d, %v, want a copy STATUS_INVALID_HANDLE", r.n, r.err)
		}
	} else if wantStatus != 0 {
		checkClosedMetadataError(t, operation, r.err, wantStatus)
		if r.stat != nil {
			t.Fatalf("failed stat returned %v", r.stat)
		}
	} else {
		check(r.err)
		if operation == "stat" && (r.stat == nil || r.stat.Name() != file || r.stat.Size() != size) {
			t.Fatalf("unexpected stat result after denied CLOSE: %v", r.stat)
		}
		if operation == "copy" && r.n != size {
			t.Fatalf("copy returned %d bytes after denied CLOSE, want %d", r.n, size)
		}
		go serveCloseHandle(peer, &id, 0)
		check(opened.Close())
	}
	if destination != nil {
		go serveCloseHandle(peer, &destinationID, 0)
		check(destination.Close())
	}
}

func completeCreditTimeCopy(t *testing.T, peer net.Conn, sourceID, destinationID w.FileId, key []byte, size uint32) {
	t.Helper()
	le := binary.LittleEndian
	packet := receive(peer, w.SMB2_QUERY_INFO)
	query := w.QueryInfoRequestDecoder(packet.Data())
	if query.IsInvalid() || *query.FileId().Decode() != sourceID || query.InfoType() != w.SMB2_0_INFO_FILE ||
		query.FileInfoClass() != w.FileStandardInformation || query.OutputBufferLength() != 24 {
		t.Fatal("expected the copy's length query on the source handle")
	}
	standard := make(closedMetadataPayload, 24)
	le.PutUint64(standard[8:], uint64(size))
	reply(peer, packet, 1, 0, &w.QueryInfoResponse{Output: standard})

	packet = receive(peer, w.SMB2_IOCTL)
	request := w.IoctlRequestDecoder(packet.Data())
	if request.IsInvalid() || *request.FileId().Decode() != destinationID || request.CtlCode() != w.FSCTL_SRV_COPYCHUNK ||
		request.Flags() != w.SMB2_0_IOCTL_IS_FSCTL || request.MaxOutputResponse() != 24 || request.InputCount() != 56 {
		t.Fatal("expected a copy chunk on the destination handle")
	}
	input := packet[request.InputOffset():][:request.InputCount()]
	if !bytes.Equal(input[:24], key) || le.Uint32(input[24:]) != 1 || le.Uint64(input[32:]) != 0 ||
		le.Uint64(input[40:]) != 0 || le.Uint32(input[48:]) != size {
		t.Fatal("unexpected copy chunk data")
	}
	counts := make(closedMetadataPayload, 12)
	le.PutUint32(counts, 1)
	le.PutUint32(counts[4:], size)
	le.PutUint32(counts[8:], size)
	reply(peer, packet, 1, 0, &w.IoctlResponse{CtlCode: request.CtlCode(), FileId: &destinationID,
		Input: closedMetadataPayload{}, Output: counts})
}

func TestFileMetadataAfterClose(t *testing.T) {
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
		serveClosedMetadata(server)
	}()

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	opened, err := share.Open(file)
	check(err)
	check(opened.Close())

	stat, err := opened.Stat()
	checkClosedMetadataError(t, "stat", err, erref.STATUS_INVALID_HANDLE)
	if stat != nil {
		t.Fatalf("failed stat returned %v", stat)
	}
	fs, err := opened.Statfs()
	checkClosedMetadataError(t, "statfs", err, erref.STATUS_INVALID_HANDLE)
	if fs != nil {
		t.Fatalf("failed statfs returned %v", fs)
	}
	if err := opened.Truncate(-1); err != os.ErrInvalid {
		t.Fatalf("negative truncate returned %v", err)
	}
	checkClosedMetadataError(t, "truncate", opened.Truncate(9), erref.STATUS_INVALID_HANDLE)
	checkClosedMetadataError(t, "chmod", opened.Chmod(0444), erref.STATUS_INVALID_HANDLE)

	stat, err = opened.Stat()
	check(err)
	if stat.Name() != file || stat.Size() != 7 {
		t.Fatalf("successful stat returned %s with size %d", stat.Name(), stat.Size())
	}
	fs, err = opened.Statfs()
	check(err)
	if fs.BlockSize() != 512 || fs.FragmentSize() != 8 || fs.TotalBlockCount() != 80 ||
		fs.FreeBlockCount() != 40 || fs.AvailableBlockCount() != 20 {
		t.Fatalf("unexpected volume metadata: %+v", fs)
	}
	check(opened.Truncate(9))
	checkClosedMetadataError(t, "chmod", opened.Chmod(0444), erref.STATUS_NOT_SUPPORTED)
	check(opened.Chmod(0444))
	<-done
	t.Log("Post-close metadata requests used zero file IDs and returned the peer's errors or results.")
}

func checkClosedMetadataError(t *testing.T, operation string, err error, status erref.NtStatus) {
	t.Helper()
	path, ok := err.(*os.PathError)
	if !ok || path.Op != operation || path.Path != file {
		t.Fatalf("expected %s path error for %s, got %v", operation, file, err)
	}
	cause, ok := path.Err.(*smb.ResponseError)
	if !ok || cause.Code != uint32(status) {
		t.Fatalf("%s: expected status %08x, got %v", operation, status, path.Err)
	}
}

func serveClosedMetadata(conn net.Conn) {
	le := binary.LittleEndian
	all := make(closedMetadataPayload, 100)
	le.PutUint64(all[40:], 4096)
	le.PutUint64(all[48:], 7)
	fs := make(closedMetadataPayload, 32)
	le.PutUint64(fs, 80)
	le.PutUint64(fs[8:], 20)
	le.PutUint64(fs[16:], 40)
	le.PutUint32(fs[24:], 8)
	le.PutUint32(fs[28:], 512)
	end := make([]byte, 8)
	le.PutUint64(end, 9)
	basic := make(closedMetadataPayload, 40)
	le.PutUint32(basic[32:], w.FILE_ATTRIBUTE_ARCHIVE)
	readOnly := bytes.Clone(basic)
	le.PutUint32(readOnly[32:], w.FILE_ATTRIBUTE_ARCHIVE|w.FILE_ATTRIBUTE_READONLY)

	queryClosedMetadata(conn, w.SMB2_0_INFO_FILE, w.FileAllInformation, nil)
	queryClosedMetadata(conn, w.SMB2_0_INFO_FILESYSTEM, w.FileFsFullSizeInformation, nil)
	setClosedMetadata(conn, w.FileEndOfFileInformation, end, erref.STATUS_INVALID_HANDLE)
	queryClosedMetadata(conn, w.SMB2_0_INFO_FILE, w.FileBasicInformation, nil)

	queryClosedMetadata(conn, w.SMB2_0_INFO_FILE, w.FileAllInformation, all)
	queryClosedMetadata(conn, w.SMB2_0_INFO_FILESYSTEM, w.FileFsFullSizeInformation, fs)
	setClosedMetadata(conn, w.FileEndOfFileInformation, end, 0)
	for _, status := range []erref.NtStatus{erref.STATUS_NOT_SUPPORTED, 0} {
		queryClosedMetadata(conn, w.SMB2_0_INFO_FILE, w.FileBasicInformation, basic)
		setClosedMetadata(conn, w.FileBasicInformation, readOnly, status)
	}
}

func queryClosedMetadata(conn net.Conn, infoType, infoClass byte, output closedMetadataPayload) {
	packet := receive(conn, w.SMB2_QUERY_INFO)
	query := w.QueryInfoRequestDecoder(packet.Data())
	if query.IsInvalid() || query.InfoType() != infoType || query.FileInfoClass() != infoClass ||
		*query.FileId().Decode() != (w.FileId{}) {
		panic("unexpected post-close QUERY_INFO request")
	}
	if output == nil {
		reply(conn, packet, 1, erref.STATUS_INVALID_HANDLE, &w.ErrorResponse{})
	} else {
		reply(conn, packet, 1, 0, &w.QueryInfoResponse{Output: output})
	}
}

func setClosedMetadata(conn net.Conn, infoClass byte, input []byte, status erref.NtStatus) {
	packet := receive(conn, w.SMB2_SET_INFO)
	set := w.SetInfoRequestDecoder(packet.Data())
	if set.IsInvalid() || set.InfoType() != w.SMB2_0_INFO_FILE || set.FileInfoClass() != infoClass ||
		*set.FileId().Decode() != (w.FileId{}) || !bytes.Equal(packet.Data()[set.BufferOffset()-64:], input) {
		panic("unexpected post-close SET_INFO request")
	}
	if status == 0 {
		reply(conn, packet, 1, 0, &w.SetInfoResponse{})
	} else {
		reply(conn, packet, 1, status, &w.ErrorResponse{})
	}
}

type closedMetadataPayload []byte

func (p closedMetadataPayload) Size() int         { return len(p) }
func (p closedMetadataPayload) Encode(dst []byte) { copy(dst, p) }
