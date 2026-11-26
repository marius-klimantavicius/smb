// Run alongside generate-read-file.go and file-close_test.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

type shareNamesRead struct {
	prefix              int
	incompleteSuccess   bool
	fragmentBoundary    int
	status              erref.NtStatus
	emptyRead           bool
	emptyInitialRead    bool
	closeAfterFirstRead bool
	cancelDuring        uint16
}

func TestShareNamesAndLogoff(t *testing.T) {
	cases := []struct {
		name string
		read shareNamesRead
	}{
		{"complete", shareNamesRead{}},
		{"cancel-open", shareNamesRead{cancelDuring: w.SMB2_CREATE}},
		{"cancel-bind", shareNamesRead{cancelDuring: w.SMB2_IOCTL}},
		{"cancel-close", shareNamesRead{cancelDuring: w.SMB2_CLOSE}},
		{"overflow-prefix-8", shareNamesRead{prefix: 8}},
		{"overflow-prefix-40", shareNamesRead{prefix: 40}},
		{"incomplete-success", shareNamesRead{prefix: 48, incompleteSuccess: true}},
		{"two-fragments", shareNamesRead{prefix: 40, fragmentBoundary: 56}},
		{"complete-first-fragment", shareNamesRead{prefix: 68, fragmentBoundary: 68}},
		{"empty-read-after-all-share-records", shareNamesRead{prefix: 68, fragmentBoundary: 68,
			emptyInitialRead: true, closeAfterFirstRead: true}},
		{"first-read-completes-share-records", shareNamesRead{prefix: 40, fragmentBoundary: 68, closeAfterFirstRead: true}},
		{"empty-read-with-partial-trailer", shareNamesRead{prefix: 72, fragmentBoundary: 72, emptyInitialRead: true, closeAfterFirstRead: true}},
		{"continuation-access-denied", shareNamesRead{prefix: 40, status: erref.STATUS_ACCESS_DENIED}},
		{"continuation-eof", shareNamesRead{prefix: 40, status: erref.STATUS_END_OF_FILE}},
		{"empty-continuation-without-rpc-header", shareNamesRead{prefix: 8, emptyRead: true}},
		{"empty-initial-continuation-with-partial-fragment-then-eof", shareNamesRead{prefix: 40,
			emptyInitialRead: true, status: erref.STATUS_END_OF_FILE}},
		{"empty-initial-continuation-then-eof", shareNamesRead{prefix: 56, fragmentBoundary: 56,
			emptyInitialRead: true, status: erref.STATUS_END_OF_FILE}},
		{"empty-initial-and-later-continuations", shareNamesRead{prefix: 56, fragmentBoundary: 56,
			emptyInitialRead: true, emptyRead: true}},
		{"empty-initial-continuation-then-last-fragment", shareNamesRead{prefix: 56, fragmentBoundary: 56,
			emptyInitialRead: true}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) { checkShareNamesAndLogoff(t, test.read) })
	}
}

func checkShareNamesAndLogoff(t *testing.T, read shareNamesRead) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logoff := make(chan w.PacketCodec, 1)
	go func() {
		handshake(server)
		serveShareListing(server, read, cancel)
		disconnect := receive(server, w.SMB2_TREE_DISCONNECT)
		if disconnect.TreeId() != 17 || disconnect.SessionId() != 13 ||
			w.TreeDisconnectRequestDecoder(disconnect.Data()).IsInvalid() {
			panic("unexpected IPC$ tree disconnect")
		}
		reply(server, disconnect, 1, 0, &treeDisconnectResponse{})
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
	names, err := session.WithContext(ctx).ListSharenames()
	if read.cancelDuring == w.SMB2_CREATE || read.cancelDuring == w.SMB2_IOCTL {
		op := "listSharenames"
		if read.cancelDuring == w.SMB2_CREATE {
			op = "open"
		}
		var pathErr *os.PathError
		var cause *smb.ContextError
		if !errors.As(err, &pathErr) || pathErr.Op != op || pathErr.Path != "srvsvc" ||
			!errors.As(err, &cause) || cause.Err != context.Canceled {
			t.Fatalf("expected canceled %s on srvsvc, got %v", op, err)
		}
	} else if read.status != 0 {
		pathErr, ok := err.(*os.PathError)
		if names != nil || !ok || pathErr.Op != "listSharenames" || pathErr.Path != "srvsvc" {
			t.Fatalf("unexpected continuation error %v", err)
		}
		if read.status == erref.STATUS_ACCESS_DENIED && pathErr.Err != os.ErrPermission {
			t.Fatalf("unexpected permission cause %T: %v", pathErr.Err, pathErr.Err)
		}
		if read.status == erref.STATUS_END_OF_FILE {
			status, ok := pathErr.Err.(*smb.ResponseError)
			if !ok || status.Code != uint32(read.status) || errors.Is(err, io.EOF) {
				t.Fatalf("unexpected EOF cause %T: %v", pathErr.Err, pathErr.Err)
			}
		}
	} else if read.incompleteSuccess || read.emptyRead {
		pathErr, ok := err.(*os.PathError)
		if names != nil || !ok || pathErr.Op != "listSharenames" || pathErr.Path != "srvsvc" {
			t.Fatalf("incomplete listing = %q, %v", names, err)
		}
		if invalid, ok := pathErr.Err.(*smb.InvalidResponseError); !ok ||
			invalid.Error() != "invalid response error: broken net share enum response format" {
			t.Fatalf("incomplete listing = %q, %v", names, err)
		}
	} else if err != nil || len(names) != 1 || names[0] != "A" {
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
	t.Logf("ListSharenames = %q, %v. Ordinary LOGOFF slots = %x, %x.", names, err, request[8:12], request[32:40])
}

func serveShareListing(server net.Conn, read shareNamesRead, cancel context.CancelFunc) {
	if read.cancelDuring == w.SMB2_CREATE {
		receive(server, w.SMB2_CREATE)
		cancel()
		return
	}
	fileID := serveOpen(server)
	if read.cancelDuring == w.SMB2_IOCTL {
		receive(server, w.SMB2_IOCTL)
		cancel()
		return
	}
	serveShareNamesPDU(server, fileID, 11, shareNamesRead{},
		"05000c03100000003800000078563412d016d016b6530000000028000100000000000000"+
			"045d888aeb1cc9119fe808002b10486002000000")
	serveShareNamesPDU(server, fileID, 0, read,
		"050002031000000050000000785634123800000000000700"+
			"00000000000000000000020001000000040002000100000008000200"+
			"02000000000000000200000041000000010000000000000005000000")
	closeRequest := receive(server, w.SMB2_CLOSE)
	closeHandle := w.CloseRequestDecoder(closeRequest.Data())
	if closeRequest.TreeId() != 17 || closeRequest.SessionId() != 13 || closeHandle.IsInvalid() ||
		*closeHandle.FileId().Decode() != *fileID {
		panic("unexpected srvsvc pipe close")
	}
	if read.cancelDuring == w.SMB2_CLOSE {
		cancel()
		return
	}
	now := &w.Filetime{}
	reply(server, closeRequest, 1, 0, &w.CloseResponse{
		CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
	})
}

func serveShareNamesPDU(conn net.Conn, fileID *w.FileId, pduType byte, continuation shareNamesRead, responseHex string) {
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
	boundary := continuation.fragmentBoundary
	if boundary != 0 {
		response[3] = 1
		binary.LittleEndian.PutUint16(response[8:], uint16(boundary))
	}
	output := response
	var status erref.NtStatus
	prefix := continuation.prefix
	if prefix > 0 {
		output = response[:prefix]
		if continuation.incompleteSuccess {
			output[3] = 1 // First RPC fragment, with more names to follow.
			binary.LittleEndian.PutUint16(output[8:], uint16(prefix))
		} else {
			status = erref.STATUS_BUFFER_OVERFLOW
		}
	}
	reply(conn, request, 1, status, &w.IoctlResponse{
		CtlCode: w.FSCTL_PIPE_TRANSCEIVE, FileId: fileID, Input: shareNamesPDU(nil), Output: shareNamesPDU(output),
	})
	if status == erref.STATUS_BUFFER_OVERFLOW {
		receiveRead := func(length uint32) w.PacketCodec {
			packet := receive(conn, w.SMB2_READ)
			read := w.ReadRequestDecoder(packet.Data())
			if read.IsInvalid() || *read.FileId().Decode() != *fileID || read.MinimumCount() != 1 ||
				read.Length() != length || read.Offset() != 0 {
				panic(fmt.Sprintf("expected %d-byte continuation READ at offset zero on srvsvc", length))
			}
			return packet
		}
		packet := receiveRead(uint32(4280 - prefix))
		if continuation.emptyInitialRead {
			reply(conn, packet, 1, 0, &w.ReadResponse{})
			if continuation.closeAfterFirstRead {
				return
			}
			packet = receiveRead(4280)
		}
		if continuation.status != 0 {
			reply(conn, packet, 1, continuation.status, &w.ErrorResponse{})
			return
		}
		if continuation.emptyRead {
			reply(conn, packet, 1, 0, &w.ReadResponse{})
			return
		}
		if boundary != 0 {
			if prefix < boundary {
				reply(conn, packet, 1, 0, &w.ReadResponse{Data: response[prefix:boundary]})
				if continuation.closeAfterFirstRead {
					return
				}
				packet = receiveRead(4280)
			}
			last := append(append([]byte{}, response[:24]...), response[boundary:]...)
			last[3] = 2
			binary.LittleEndian.PutUint16(last[8:], uint16(len(last)))
			binary.LittleEndian.PutUint32(last[16:], uint32(len(last)-24))
			reply(conn, packet, 1, 0, &w.ReadResponse{Data: last})
		} else {
			reply(conn, packet, 1, 0, &w.ReadResponse{Data: response[prefix:]})
		}
	}
}

type shareNamesPDU []byte

func (p shareNamesPDU) Size() int         { return len(p) }
func (p shareNamesPDU) Encode(dst []byte) { copy(dst, p) }
