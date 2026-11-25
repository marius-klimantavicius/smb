// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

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
