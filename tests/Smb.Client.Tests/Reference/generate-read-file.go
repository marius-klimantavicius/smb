// Run from a disposable copy of go-smb2 v1.1.0 under cmd/read-file-vectors.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	"github.com/hirochachacha/go-smb2/internal/ntlm"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/spnego"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

const (
	full   = -1
	eof    = -2
	denied = -3
	file   = "remote.bin"
)

type scenario struct {
	name        string
	credits     uint16
	size        int64
	replies     []int
	closeStatus erref.NtStatus
}

func main() {
	const credit = 64 * 1024
	const mebibyte = 1024 * 1024
	fmt.Println("# name\tcredits\tadvertised size\tclose status\treads (offset:length:charge:reply)\treturned length\tSHA-256\tresult")
	for _, fixture := range []scenario{
		{"small-close-error", 1, 3, []int{3, eof}, erref.STATUS_ACCESS_DENIED},
		{"exact-small", 1, 600, []int{600, eof}, 0},
		{"below-minimum-window", 1, 510, []int{eof}, 0},
		{"at-minimum-window", 1, 511, []int{eof}, 0},
		{"above-minimum-window", 1, 512, []int{eof}, 0},
		{"empty", 1, 0, []int{eof}, 0},
		{"growth", 1, 0, []int{0, full, full, full, 2, eof}, 0},
		{"page-growth", 1, 32750, []int{full, eof}, 0},
		{"at-credit-boundary", 2, credit - 1, []int{eof}, 0},
		{"above-credit-boundary-one-credit", 1, credit, []int{3, eof}, 0},
		{"above-credit-boundary-two-credits", 2, credit, []int{3, eof}, 0},
		{"large-exact-with-credit-trimming", 8, mebibyte + 17, []int{full, full, 17, eof}, 0},
		{"multi-chunk-eof", 16, mebibyte + 17, []int{full, eof, eof}, 0},
		{"size-overflow", 1, math.MaxInt64, []int{2, eof}, 0},
		{"error-in-first-window", 1, 2*credit + 4, []int{full, denied}, 0},
		{"error-after-completed-window", 1, 2*credit + 4, []int{3, full, denied}, erref.STATUS_INVALID_HANDLE},
	} {
		record(fixture)
	}
}

func record(fixture scenario) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	trace := make(chan []string, 1)
	go func() {
		handshake(server)
		trace <- serveReadFile(server, fixture)
	}()

	dialer := smb.Dialer{
		MaxCreditBalance: fixture.credits,
		Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator:        &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
	}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	data, err := share.ReadFile(file)
	result := "ok"
	if err != nil {
		var path *os.PathError
		if !errors.As(err, &path) || path.Op != "read" || path.Path != file || !errors.Is(err, os.ErrPermission) {
			panic(err)
		}
		result = "denied"
	}
	fmt.Printf("%s\t%d\t%d\t%08x\t%s\t%d\t%x\t%s\n", fixture.name, fixture.credits, fixture.size,
		uint32(fixture.closeStatus), strings.Join(<-trace, ","), len(data), sha256.Sum256(data), result)
}

func handshake(conn net.Conn) {
	handshakeWithIOLimit(conn, 1024*1024)
}

func handshakeWithIOLimit(conn net.Conn, limit uint32) {
	handshakeWithIOLimits(conn, limit, limit)
}

func handshakeWithIOLimits(conn net.Conn, readLimit, writeLimit uint32) {
	authenticateFixtureClient(conn, readLimit, writeLimit)
	reply(conn, receive(conn, w.SMB2_TREE_CONNECT), 1, 0, &w.TreeConnectResponse{
		PacketHeader: w.PacketHeader{TreeId: 17}, ShareType: w.SMB2_SHARE_TYPE_DISK,
	})
}

func authenticateFixtureClient(conn net.Conn, readLimit, writeLimit uint32) {
	reply(conn, receive(conn, w.SMB2_NEGOTIATE), 1, 0, &w.NegotiateResponse{
		SecurityMode: w.SMB2_NEGOTIATE_SIGNING_ENABLED, DialectRevision: w.SMB210,
		Capabilities:    w.SMB2_GLOBAL_CAP_LARGE_MTU,
		MaxTransactSize: 1024 * 1024, MaxReadSize: readLimit, MaxWriteSize: writeLimit,
		SystemTime: &w.Filetime{}, ServerStartTime: &w.Filetime{},
	})

	setup := receive(conn, w.SMB2_SESSION_SETUP)
	initial, err := spnego.DecodeNegTokenInit(w.SessionSetupRequestDecoder(setup.Data()).SecurityBuffer())
	check(err)
	acceptor := ntlm.NewServer("FIXTURE")
	acceptor.AddAccount("local", "synthetic")
	challenge, err := acceptor.Challenge(initial.MechToken)
	check(err)
	token, err := spnego.EncodeNegTokenResp(1, spnego.NlmpOid, challenge, nil)
	check(err)
	reply(conn, setup, 1, erref.STATUS_MORE_PROCESSING_REQUIRED, &w.SessionSetupResponse{
		PacketHeader:   w.PacketHeader{SessionId: 13},
		SecurityBuffer: token,
	})
	setup = receive(conn, w.SMB2_SESSION_SETUP)
	authenticate, err := spnego.DecodeNegTokenResp(w.SessionSetupRequestDecoder(setup.Data()).SecurityBuffer())
	check(err)
	check(acceptor.Authenticate(authenticate.ResponseToken))
	reply(conn, setup, 1, 0, &w.SessionSetupResponse{})
}

func serveReadFile(conn net.Conn, fixture scenario) []string {
	return serveReadFileAt(conn, fixture, file, 0)
}

func serveReadFileAt(conn net.Conn, fixture scenario, path string, openStatus erref.NtStatus) []string {
	now := &w.Filetime{}
	fileID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	open := receive(conn, w.SMB2_CREATE)
	create := w.CreateRequestDecoder(open.Data())
	if create.DesiredAccess() != w.GENERIC_READ || create.CreateDisposition() != w.FILE_OPEN {
		panic("expected a read-only open of the existing file")
	}
	start := int(create.NameOffset())
	if actual := utf16le.DecodeToString(open[start : start+int(create.NameLength())]); actual != path {
		panic(fmt.Sprintf("expected CREATE path %q, got %q", path, actual))
	}
	if openStatus != 0 {
		reply(conn, open, fixture.credits, openStatus, &w.ErrorResponse{})
		return nil
	}
	reply(conn, open, fixture.credits, 0, &w.CreateResponse{
		EndofFile: fixture.size, FileId: fileID,
		CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
	})

	var trace []string
	for i, size := range fixture.replies {
		packet := receive(conn, w.SMB2_READ)
		read := w.ReadRequestDecoder(packet.Data())
		if read.MinimumCount() != 1 || *read.FileId().Decode() != *fileID {
			panic("invalid READ request")
		}
		if size == full {
			size = int(read.Length())
		}
		trace = append(trace, fmt.Sprintf("%d:%d:%d:%d", read.Offset(), read.Length(), packet.CreditCharge(), size))
		switch size {
		case eof:
			reply(conn, packet, packet.CreditCharge(), erref.STATUS_END_OF_FILE, &w.ErrorResponse{})
		case denied:
			reply(conn, packet, packet.CreditCharge(), erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		default:
			if size > int(read.Length()) {
				panic("response exceeds READ length")
			}
			data := make([]byte, size)
			for j := range data {
				data[j] = byte(j + i*31)
			}
			reply(conn, packet, packet.CreditCharge(), 0, &w.ReadResponse{Data: data})
		}
	}

	closeRequest := receive(conn, w.SMB2_CLOSE)
	if fixture.closeStatus != 0 {
		reply(conn, closeRequest, 1, fixture.closeStatus, &w.ErrorResponse{})
	} else {
		reply(conn, closeRequest, 1, 0, &w.CloseResponse{
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
	}
	return trace
}

func receive(conn net.Conn, command uint16) w.PacketCodec {
	var size [4]byte
	_, err := io.ReadFull(conn, size[:])
	check(err)
	packet := w.PacketCodec(make([]byte, binary.BigEndian.Uint32(size[:])))
	_, err = io.ReadFull(conn, packet)
	check(err)
	if packet.Command() != command {
		panic(fmt.Sprintf("expected command %d, got %d", command, packet.Command()))
	}
	return packet
}

func reply(conn net.Conn, request w.PacketCodec, credits uint16, status erref.NtStatus, response w.Packet) {
	header := response.Header()
	header.Flags = w.SMB2_FLAGS_SERVER_TO_REDIR
	header.Command = request.Command()
	header.MessageId = request.MessageId()
	header.Status = uint32(status)
	header.CreditRequestResponse = credits
	if header.SessionId == 0 {
		header.SessionId = request.SessionId()
	}
	if header.TreeId == 0 {
		header.TreeId = request.TreeId()
	}

	frame := make([]byte, 4+response.Size())
	binary.BigEndian.PutUint32(frame, uint32(len(frame)-4))
	response.Encode(frame[4:])
	if _, ok := response.(*w.ReadResponse); ok {
		// The upstream encoder writes the body-relative offset. READ replies use a header-relative offset.
		frame[4+64+2] = 64 + 16
	}
	_, err := conn.Write(frame)
	check(err)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
