// Run alongside generate-read-file.go and file-close_test.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestShareNamesAndLogoff(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))

	logoff := make(chan w.PacketCodec, 1)
	go func() {
		handshake(server)
		now := &w.Filetime{}
		fileID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
		reply(server, receive(server, w.SMB2_CREATE), 1, 0, &w.CreateResponse{
			FileId: fileID, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		serveShareNamesPDU(server, fileID, 11,
			"05000c03100000003800000078563412d016d016b6530000000028000100000000000000"+
				"045d888aeb1cc9119fe808002b10486002000000")
		serveShareNamesPDU(server, fileID, 0,
			"050002031000000050000000785634123800000000000700"+
				"00000000000000000000020001000000040002000100000008000200"+
				"02000000000000000200000041000000010000000000000005000000")
		reply(server, receive(server, w.SMB2_CLOSE), 1, 0, &w.CloseResponse{
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		reply(server, receive(server, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
		request := receive(server, w.SMB2_LOGOFF)
		logoff <- request
		reply(server, request, 1, 0, &w.LogoffResponse{})
	}()

	dialer := smb.Dialer{
		MaxCreditBalance: 1,
		Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator:        &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
	}
	session, err := dialer.Dial(client)
	if err != nil {
		t.Fatal(err)
	}
	names, err := session.ListSharenames()
	if err != nil || len(names) != 1 || names[0] != "A" {
		t.Fatalf("ListSharenames with Windows result 5 = %q, %v", names, err)
	}
	if err := session.Logoff(); err != nil {
		t.Fatal(err)
	}
	request := <-logoff
	if request.Status() != 0 || request.AsyncId() != 0 || request.Flags()&w.SMB2_FLAGS_ASYNC_COMMAND != 0 ||
		w.LogoffRequestDecoder(request.Data()).IsInvalid() {
		t.Fatalf("unexpected ordinary LOGOFF packet %x", []byte(request))
	}
	t.Logf("ListSharenames = %q, nil. Ordinary LOGOFF slots = %x, %x.", names, request[8:12], request[32:40])
}

func serveShareNamesPDU(conn net.Conn, fileID *w.FileId, pduType byte, responseHex string) {
	request := receive(conn, w.SMB2_IOCTL)
	ioctl := w.IoctlRequestDecoder(request.Data())
	if ioctl.IsInvalid() || ioctl.CtlCode() != w.FSCTL_PIPE_TRANSCEIVE {
		panic("unexpected pipe transceive request")
	}
	offset, count := int(ioctl.InputOffset()), int(ioctl.InputCount())
	if offset < 64+56 || offset > len(request) || count < 16 || count > len(request)-offset {
		panic("invalid pipe transceive input range")
	}
	input := request[offset : offset+count]
	if input[2] != pduType {
		panic("unexpected pipe transceive request")
	}
	response, err := hex.DecodeString(responseHex)
	check(err)
	binary.LittleEndian.PutUint32(response[12:16], binary.LittleEndian.Uint32(input[12:16]))
	reply(conn, request, 1, 0, &w.IoctlResponse{
		CtlCode: w.FSCTL_PIPE_TRANSCEIVE, FileId: fileID, Input: shareNamesPDU(nil), Output: shareNamesPDU(response),
	})
}

type shareNamesPDU []byte

func (p shareNamesPDU) Size() int         { return len(p) }
func (p shareNamesPDU) Encode(dst []byte) { copy(dst, p) }
