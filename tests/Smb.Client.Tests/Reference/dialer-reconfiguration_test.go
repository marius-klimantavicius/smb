// Run alongside generate-read-file.go and file-close_test.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	"github.com/hirochachacha/go-smb2/internal/ntlm"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/spnego"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

func TestDialerReconfiguration(t *testing.T) {
	first := &smb.NTLMInitiator{User: "first", Password: "first-password", Domain: "FIXTURE"}
	second := &smb.NTLMInitiator{User: "second", Password: "second-password", Domain: "FIXTURE"}
	template := smb.Negotiator{SpecifiedDialect: w.SMB210, RequireMessageSigning: true}
	dialer := smb.Dialer{Negotiator: template, Initiator: first}
	zero := [16]byte{}
	explicit := [16]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	template = smb.Negotiator{ClientGuid: explicit, SpecifiedDialect: w.SMB202}
	defaultCredits := dialCredits{[]uint16{1}, 126, 1, 126, 1, 126, 0}
	smallCredits := dialCredits{[]uint16{1}, 5, 1, 5, 1, 5, 0}
	generated := checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, defaultCredits, zero, first, false, startupCredits)
	if dialer.Negotiator.ClientGuid != zero {
		t.Fatal("generated GUID was stored")
	}

	dialer.MaxCreditBalance = 7
	dialer.Initiator = second
	dialer.Negotiator.SpecifiedDialect = w.SMB202
	dialer.Negotiator.RequireMessageSigning = false
	dialer.Negotiator.ClientGuid = explicit
	checkReconfiguredDial(t, &dialer, w.SMB202, w.SMB2_NEGOTIATE_SIGNING_ENABLED, smallCredits, explicit, second, false, startupCredits)

	dialer.Negotiator = template
	template.ClientGuid = zero
	checkReconfiguredDial(t, &dialer, w.SMB202, w.SMB2_NEGOTIATE_SIGNING_ENABLED, smallCredits, explicit, second, false, startupCredits)

	dialer.MaxCreditBalance = 0
	dialer.Negotiator = smb.Negotiator{SpecifiedDialect: w.SMB210, RequireMessageSigning: true}
	dialer.Initiator = first
	regenerated := checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, defaultCredits, zero, first, false, startupCredits)
	if regenerated == generated || dialer.Negotiator.ClientGuid != zero {
		t.Fatal("expected a fresh wire GUID and a zero stored GUID")
	}
	t.Log("The same dialer authenticated four sessions. Both SESSION_SETUP requests asked for 126 credits with SMB 2.1 and 5 with SMB 2.0.2. All four LOGOFF exchanges were signed.")
}

func TestDialerCreditRequests(t *testing.T) {
	first := &smb.NTLMInitiator{User: "first", Password: "first-password", Domain: "FIXTURE"}
	for _, tc := range []struct {
		name             string
		balance          uint16
		credits          dialCredits
		cancelFinalSetup bool
	}{
		{"default-several-grants", 0, dialCredits{[]uint16{4}, 123, 3, 121, 2, 120, 0}, false},
		{"small-several-grants", 7, dialCredits{[]uint16{4}, 2, 2, 1, 1, 1, 0}, false},
		{"balance-filled", 7, dialCredits{[]uint16{9}, 1, 2, 1, 1, 1, 0}, false},
		{"wildcard-retry", 7, dialCredits{[]uint16{1, 2}, 3, 2, 2, 1, 2, 0}, false},
		{"two-wildcards", 7, dialCredits{[]uint16{1, 1, 1}, 3, 2, 2, 1, 2, 0}, false},
		{"wildcard-retry-zero-grant", 7, dialCredits{[]uint16{2, 0}, 5, 2, 4, 1, 4, 0}, false},
		{"single-credit", 1, dialCredits{[]uint16{1}, 1, 1, 1, 1, 1, 0}, false},
		{"zero-credit-challenge", 1, dialCredits{[]uint16{1}, 1, 0, 2, 1, 2, 0}, false},
		{"zero-grants-retain-startup-credit", 1, dialCredits{[]uint16{0}, 2, 0, 3, 0, 4, 1}, false},
		{"oversized-grant-fills-balance", 7, dialCredits{[]uint16{9}, 1, 2, 1, 0, 2, 7}, false},
		{"wildcard-zero-grant-before-retry", 7, dialCredits{[]uint16{0, 6}, 1, 0, 2, 0, 3, 7}, false},
		{"cancel-final-setup", 1, dialCredits{[]uint16{1}, 1, 0, 2, 1, 2, 0}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offered := w.SMB210
			if len(tc.credits.negotiateGrants) > 1 {
				offered = w.SMB202
			}
			dialer := smb.Dialer{
				MaxCreditBalance: tc.balance,
				Negotiator:       smb.Negotiator{SpecifiedDialect: uint16(offered), RequireMessageSigning: true},
				Initiator:        first,
			}
			checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, tc.credits, [16]byte{}, first,
				tc.cancelFinalSetup, startupCredits)
			if len(tc.credits.negotiateGrants) > 1 {
				if dialer.Negotiator.SpecifiedDialect != w.SMB210 {
					t.Fatalf("dialer dialect after wildcard: %x", dialer.Negotiator.SpecifiedDialect)
				}
				checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED,
					dialCredits{[]uint16{1}, 5, 1, 5, 1, 5, 0}, [16]byte{}, first, false, startupCredits)
			}
		})
	}
}

func TestDialerLifecycleCreditRequests(t *testing.T) {
	account := &smb.NTLMInitiator{User: "first", Password: "first-password", Domain: "FIXTURE"}
	dialer := smb.Dialer{
		MaxCreditBalance: 1,
		Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210, RequireMessageSigning: true},
		Initiator:        account,
	}
	checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED,
		dialCredits{[]uint16{1}, 1, 1, 1, 1, 1, 0}, [16]byte{}, account, false, lifecycleCredits)
}

func TestDialerFileCreditRequests(t *testing.T) {
	for _, tc := range []struct {
		name     string
		scenario creditScenario
	}{{"pending", pendingCredits}, {"file-errors", fileErrorCredits}} {
		t.Run(tc.name, func(t *testing.T) {
			account := &smb.NTLMInitiator{User: "first", Password: "first-password", Domain: "FIXTURE"}
			dialer := smb.Dialer{
				MaxCreditBalance: 2,
				Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210, RequireMessageSigning: true},
				Initiator:        account,
			}
			checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED,
				dialCredits{[]uint16{1}, 1, 1, 1, 1, 1, 2}, [16]byte{}, account, false, tc.scenario)
		})
	}
}

type creditScenario int

const (
	startupCredits creditScenario = iota
	lifecycleCredits
	pendingCredits
	fileErrorCredits
)

type dialCredits struct {
	negotiateGrants       []uint16
	initialRequest        uint16
	challengeGrant        uint16
	finalRequest          uint16
	finalGrant            uint16
	firstOperationRequest uint16
	ioCredits             uint16
}

func checkReconfiguredDial(t *testing.T, dialer *smb.Dialer, dialect, signing uint16, credits dialCredits, guid [16]byte,
	account *smb.NTLMInitiator, cancelFinalSetup bool, scenario creditScenario) [16]byte {
	t.Helper()
	const sessionID, treeID, fileOffset = 13, 17, 7
	const sharePath, fileName = `\\fixture\share`, "credits.bin"
	window := int(credits.ioCredits) * 65536
	contents := make([]byte, window+3)
	for i := range contents {
		contents[i] = byte(17*i + 3)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	observed := make(chan [16]byte, 1)
	firstPendingSent, thirdReadDone := make(chan struct{}), make(chan struct{})
	go func() {
		var messageID uint64
		checkHeader := func(packet w.PacketCodec, request, charge uint16) {
			if packet.MessageId() != messageID || packet.CreditCharge() != charge || packet.CreditRequest() != request {
				t.Errorf("command %d: message ID %d, charge %d, request %d, expected %d, %d, %d",
					packet.Command(), packet.MessageId(), packet.CreditCharge(), packet.CreditRequest(), messageID, charge, request)
			}
			messageID += uint64(charge)
		}
		checkHandshake := func(packet w.PacketCodec, request uint16, session uint64) {
			checkHeader(packet, request, 1)
			if packet.SessionId() != session || packet.TreeId() != 0 || packet.Flags() != 0 {
				t.Errorf("command %d: session %d, tree %d, flags %d", packet.Command(), packet.SessionId(), packet.TreeId(), packet.Flags())
			}
		}
		var wireGuid [16]byte
		var capabilities uint32
		if credits.ioCredits != 0 {
			capabilities = w.SMB2_GLOBAL_CAP_LARGE_MTU
		}
		negotiateRequest := uint16(1)
		for round, grant := range credits.negotiateGrants {
			negotiate := receive(server, w.SMB2_NEGOTIATE)
			checkHandshake(negotiate, negotiateRequest, 0)
			request := w.NegotiateRequestDecoder(negotiate.Data())
			offered, selected := dialect, dialect
			if round+1 < len(credits.negotiateGrants) {
				selected = w.SMB2
				if round == 0 {
					offered = w.SMB202
				}
			}
			if dialects := request.Dialects(); len(dialects) != 1 || dialects[0] != offered || request.SecurityMode() != signing {
				t.Errorf("negotiate dialects %x, signing mode %d", dialects, request.SecurityMode())
			}
			copy(wireGuid[:], request.ClientGuid())
			if zero := ([16]byte{}); wireGuid == zero || (guid != zero && wireGuid != guid) {
				t.Errorf("unexpected wire GUID %x", wireGuid)
			}
			reply(server, negotiate, grant, 0, &w.NegotiateResponse{
				SecurityMode: w.SMB2_NEGOTIATE_SIGNING_ENABLED, DialectRevision: selected,
				Capabilities:    capabilities,
				MaxTransactSize: 1024 * 1024, MaxReadSize: 1024 * 1024, MaxWriteSize: 1024 * 1024,
				SystemTime: &w.Filetime{}, ServerStartTime: &w.Filetime{},
			})
			if grant < negotiateRequest {
				negotiateRequest = 1 + negotiateRequest - grant
			} else {
				negotiateRequest = 1
			}
		}
		messageID = 1 // The pin resets its sequence after successful negotiation, even after a retry.

		setup := receive(server, w.SMB2_SESSION_SETUP)
		checkHandshake(setup, credits.initialRequest, 0)
		initial := w.SessionSetupRequestDecoder(setup.Data())
		if initial.SecurityMode() != byte(signing) {
			t.Errorf("initial session setup signing mode %d", initial.SecurityMode())
		}
		token, err := spnego.DecodeNegTokenInit(initial.SecurityBuffer())
		check(err)
		acceptor := ntlm.NewServer("FIXTURE")
		acceptor.AddAccount(account.User, account.Password)
		challenge, err := acceptor.Challenge(token.MechToken)
		check(err)
		challengeToken, err := spnego.EncodeNegTokenResp(1, spnego.NlmpOid, challenge, nil)
		check(err)
		reply(server, setup, credits.challengeGrant, erref.STATUS_MORE_PROCESSING_REQUIRED, &w.SessionSetupResponse{
			PacketHeader: w.PacketHeader{SessionId: sessionID}, SecurityBuffer: challengeToken,
		})

		setup = receive(server, w.SMB2_SESSION_SETUP)
		checkHandshake(setup, credits.finalRequest, sessionID)
		if cancelFinalSetup {
			cancel()
			observed <- wireGuid
			return
		}
		final := w.SessionSetupRequestDecoder(setup.Data())
		if final.SecurityMode() != byte(signing) {
			t.Errorf("final session setup signing mode %d", final.SecurityMode())
		}
		authenticate, err := spnego.DecodeNegTokenResp(final.SecurityBuffer())
		check(err)
		check(acceptor.Authenticate(authenticate.ResponseToken))
		sign := hmac.New(sha256.New, acceptor.Session().SessionKey())
		receiveSigned := func(command, request, charge uint16, tree uint32) w.PacketCodec {
			packet := receive(server, command)
			checkHeader(packet, request, charge)
			if packet.SessionId() != sessionID || packet.TreeId() != tree {
				t.Errorf("command %d: session %d, tree %d", command, packet.SessionId(), packet.TreeId())
			}
			signature := append([]byte(nil), packet.Signature()...)
			packet.SetSignature(make([]byte, 16))
			sign.Reset()
			sign.Write(packet)
			if packet.Flags()&w.SMB2_FLAGS_SIGNED == 0 || !hmac.Equal(signature, sign.Sum(nil)[:16]) {
				t.Errorf("invalid signature for command %d", command)
			}
			return packet
		}
		replySigned := func(packet w.PacketCodec, grant uint16, response w.Packet) {
			header := response.Header()
			header.Flags = w.SMB2_FLAGS_SERVER_TO_REDIR | w.SMB2_FLAGS_SIGNED
			header.Command, header.MessageId = packet.Command(), packet.MessageId()
			header.SessionId, header.CreditRequestResponse = sessionID, grant
			if header.AsyncId != 0 {
				header.Flags |= w.SMB2_FLAGS_ASYNC_COMMAND
			} else if header.TreeId == 0 {
				header.TreeId = packet.TreeId()
			}
			if (scenario == pendingCredits || scenario == fileErrorCredits) && packet.Command() >= w.SMB2_LOGOFF {
				header.CreditCharge = packet.CreditCharge()
			}
			frame := make([]byte, 4+response.Size())
			binary.BigEndian.PutUint32(frame, uint32(response.Size()))
			response.Encode(frame[4:])
			if _, ok := response.(*w.ReadResponse); ok {
				frame[4+64+2] = 64 + 16 // READ response data uses a header-relative offset.
			}
			sign.Reset()
			sign.Write(frame[4:])
			w.PacketCodec(frame[4:]).SetSignature(sign.Sum(nil))
			_, err := server.Write(frame)
			check(err)
		}
		replySigned(setup, credits.finalGrant, &w.SessionSetupResponse{})

		logoffRequest, logoffGrant := credits.firstOperationRequest, uint16(1)
		if scenario == lifecycleCredits {
			checkTree := func(tree uint32, connectRequest, connectGrant, createRequest uint16) {
				replySigned(receiveSigned(w.SMB2_TREE_CONNECT, connectRequest, 1, 0), connectGrant,
					&w.TreeConnectResponse{PacketHeader: w.PacketHeader{TreeId: tree}, ShareType: w.SMB2_SHARE_TYPE_DISK})
				fileID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
				now := &w.Filetime{}
				replySigned(receiveSigned(w.SMB2_CREATE, createRequest, 1, tree), 0, &w.CreateResponse{
					FileId: fileID, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
				})
				replySigned(receiveSigned(w.SMB2_CLOSE, createRequest+1, 1, tree), 0, &w.CloseResponse{
					CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
				})
				replySigned(receiveSigned(w.SMB2_TREE_DISCONNECT, createRequest+2, 1, tree), 0, &treeDisconnectResponse{})
			}
			checkTree(treeID, 1, 0, 2)
			checkTree(treeID+1, 5, 1, 5)
			logoffRequest, logoffGrant = 8, 0
		} else if scenario == pendingCredits || scenario == fileErrorCredits {
			replySigned(receiveSigned(w.SMB2_TREE_CONNECT, 1, 1, 0), 0,
				&w.TreeConnectResponse{PacketHeader: w.PacketHeader{TreeId: treeID}, ShareType: w.SMB2_SHARE_TYPE_DISK})
			fileID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
			now := &w.Filetime{}
			replySigned(receiveSigned(w.SMB2_CREATE, 2, 1, treeID), 2, &w.CreateResponse{
				FileId: fileID, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
			receiveRead := func(offset uint64, length uint32, request, charge uint16) w.PacketCodec {
				packet := receiveSigned(w.SMB2_READ, request, charge, treeID)
				read := w.ReadRequestDecoder(packet.Data())
				if *read.FileId().Decode() != *fileID || read.Offset() != offset || read.Length() != length {
					t.Errorf("READ offset %d, length %d or handle mismatch", read.Offset(), read.Length())
				}
				return packet
			}
			var closeRequest uint16
			if scenario == pendingCredits {
				const asyncID = 23
				first := receiveRead(0, 2*65536, 2, 2)
				replySigned(first, 1, &w.ErrorResponse{PacketHeader: w.PacketHeader{Status: uint32(erref.STATUS_PENDING), AsyncId: asyncID}})
				close(firstPendingSent)
				second := receiveRead(7, 1, 2, 1)
				replySigned(first, 1, &w.ReadResponse{PacketHeader: w.PacketHeader{AsyncId: asyncID}, Data: []byte{0x41}})
				third := receiveRead(8, 1, 2, 1)
				replySigned(third, 5, &w.ReadResponse{Data: []byte{0x43}})
				select {
				case <-thirdReadDone:
				case <-time.After(time.Until(deadline)):
					t.Error("timed out waiting for the third READ")
				}
				replySigned(second, 0, &w.ReadResponse{Data: []byte{0x42}})
				closeRequest = 3
			} else {
				missing := receiveSigned(w.SMB2_CREATE, 1, 1, treeID)
				open := w.CreateRequestDecoder(missing.Data())
				start := int(open.NameOffset())
				if name := utf16le.DecodeToString(missing[start : start+int(open.NameLength())]); name != "missing.bin" {
					t.Errorf("missing CREATE path %q", name)
				}
				replySigned(missing, 0, &w.ErrorResponse{PacketHeader: w.PacketHeader{Status: uint32(erref.STATUS_OBJECT_NAME_NOT_FOUND)}})
				replySigned(receiveRead(0, 2*65536, 3, 2), 0,
					&w.ErrorResponse{PacketHeader: w.PacketHeader{Status: uint32(erref.STATUS_END_OF_FILE)}})
				denied := receiveSigned(w.SMB2_WRITE, 5, 2, treeID)
				write := w.WriteRequestDecoder(denied.Data())
				if *write.FileId().Decode() != *fileID || write.Offset() != 7 || write.Length() != 2*65536 {
					t.Error("WRITE should use the refunded READ loan")
				}
				replySigned(denied, 1, &w.ErrorResponse{PacketHeader: w.PacketHeader{Status: uint32(erref.STATUS_ACCESS_DENIED)}})
				replySigned(receiveRead(8, 2*65536, 6, 2), 0, &w.ReadResponse{Data: []byte{0x44}})
				closeRequest = 7
			}
			replySigned(receiveSigned(w.SMB2_CLOSE, closeRequest, 1, treeID), 0,
				&w.CloseResponse{CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now})
			replySigned(receiveSigned(w.SMB2_TREE_DISCONNECT, closeRequest+1, 1, treeID), 0, &treeDisconnectResponse{})
			logoffRequest, logoffGrant = closeRequest+2, 0
		} else if credits.ioCredits != 0 {
			tree := receiveSigned(w.SMB2_TREE_CONNECT, credits.firstOperationRequest, 1, 0)
			if mount := w.TreeConnectRequestDecoder(tree.Data()); mount.Path() != sharePath {
				t.Errorf("TREE_CONNECT path %q", mount.Path())
			}
			replySigned(tree, credits.firstOperationRequest, &w.TreeConnectResponse{
				PacketHeader: w.PacketHeader{TreeId: treeID}, ShareType: w.SMB2_SHARE_TYPE_DISK,
			})
			create := receiveSigned(w.SMB2_CREATE, 1, 1, treeID)
			open := w.CreateRequestDecoder(create.Data())
			start := int(open.NameOffset())
			name := utf16le.DecodeToString(create[start : start+int(open.NameLength())])
			if name != fileName || open.CreateDisposition() != w.FILE_OVERWRITE_IF {
				t.Errorf("CREATE path %q, disposition %d", name, open.CreateDisposition())
			}
			fileID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
			now := &w.Filetime{}
			replySigned(create, 1, &w.CreateResponse{FileId: fileID,
				CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now})
			chunks := []struct {
				offset, length int
				charge         uint16
			}{{0, window, credits.ioCredits}, {window, 3, 1}}
			for _, chunk := range chunks {
				packet := receiveSigned(w.SMB2_WRITE, chunk.charge, chunk.charge, treeID)
				write := w.WriteRequestDecoder(packet.Data())
				dataStart := int(write.DataOffset())
				if *write.FileId().Decode() != *fileID || write.Offset() != uint64(fileOffset+chunk.offset) ||
					write.Length() != uint32(chunk.length) ||
					!bytes.Equal(packet[dataStart:dataStart+chunk.length], contents[chunk.offset:chunk.offset+chunk.length]) {
					t.Errorf("WRITE offset %d, length %d, handle or data mismatch", write.Offset(), write.Length())
				}
				replySigned(packet, chunk.charge, &w.WriteResponse{Count: uint32(chunk.length)})
			}
			for _, chunk := range chunks {
				packet := receiveSigned(w.SMB2_READ, chunk.charge, chunk.charge, treeID)
				read := w.ReadRequestDecoder(packet.Data())
				if *read.FileId().Decode() != *fileID || read.Offset() != uint64(fileOffset+chunk.offset) ||
					read.Length() != uint32(chunk.length) || read.MinimumCount() != 1 {
					t.Errorf("READ offset %d, length %d, minimum count %d or handle mismatch", read.Offset(), read.Length(), read.MinimumCount())
				}
				replySigned(packet, chunk.charge, &w.ReadResponse{Data: contents[chunk.offset : chunk.offset+chunk.length]})
			}
			close := receiveSigned(w.SMB2_CLOSE, 1, 1, treeID)
			if *w.CloseRequestDecoder(close.Data()).FileId().Decode() != *fileID {
				t.Error("CLOSE file ID")
			}
			replySigned(close, 1, &w.CloseResponse{CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now})
			replySigned(receiveSigned(w.SMB2_TREE_DISCONNECT, 1, 1, treeID), 1, &treeDisconnectResponse{})
			logoffRequest = 1
		}
		replySigned(receiveSigned(w.SMB2_LOGOFF, logoffRequest, 1, 0), logoffGrant, &w.LogoffResponse{})
		observed <- wireGuid
	}()

	session, err := dialer.DialContext(ctx, client)
	if cancelFinalSetup {
		var contextError *smb.ContextError
		if !errors.As(err, &contextError) || !errors.Is(contextError.Err, context.Canceled) {
			t.Fatalf("expected cancellation waiting for the final SESSION_SETUP reply, got %v", err)
		}
		return <-observed
	}
	if err != nil {
		t.Fatal(err)
	}
	checkEmptyBalance := func(share *smb.Share) {
		wait, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		_, err := share.WithContext(wait).Create("blocked.bin")
		var contextError *smb.ContextError
		if !errors.As(err, &contextError) || !errors.Is(contextError.Err, context.DeadlineExceeded) {
			t.Fatalf("CREATE should wait on the empty credit balance, got %v", err)
		}
	}
	if scenario == lifecycleCredits {
		for i := 0; i < 2; i++ {
			share, err := session.Mount(sharePath)
			check(err)
			file, err := share.Create(fileName)
			check(err)
			checkEmptyBalance(share)
			check(file.Close())
			check(share.Umount())
		}
	} else if scenario == pendingCredits || scenario == fileErrorCredits {
		share, err := session.Mount(sharePath)
		check(err)
		file, err := share.Create(fileName)
		check(err)
		data := make([]byte, 3*65536)
		readByte := func(buffer []byte, offset int64, want byte) {
			if n, err := file.ReadAt(buffer, offset); err != nil || n != 1 || buffer[0] != want {
				t.Errorf("READ at %d: count %d, first byte %02x, error %v", offset, n, buffer[0], err)
			}
		}
		if scenario == pendingCredits {
			firstDone, secondDone := make(chan struct{}), make(chan struct{})
			go func() {
				readByte(data, 0, 0x41)
				close(firstDone)
			}()
			select {
			case <-firstPendingSent:
			case <-time.After(time.Until(deadline)):
				t.Fatal("timed out waiting for STATUS_PENDING")
			}
			select {
			case <-firstDone:
				t.Error("STATUS_PENDING completed the first READ")
			default:
			}
			go func() {
				readByte(make([]byte, 1), 7, 0x42)
				close(secondDone)
			}()
			<-firstDone
			readByte(make([]byte, 1), 8, 0x43)
			select {
			case <-secondDone:
				t.Error("the third reply completed the second READ")
			default:
			}
			close(thirdReadDone)
			<-secondDone
		} else {
			if _, err := share.Open("missing.bin"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("missing CREATE error %v", err)
			}
			if n, err := file.ReadAt(data, 0); n != 0 || err != io.EOF {
				t.Errorf("READ EOF: count %d, error %v", n, err)
			}
			if n, err := file.WriteAt(data, 7); n != -1 || !errors.Is(err, os.ErrPermission) {
				t.Errorf("denied WRITE: count %d, error %v", n, err)
			}
			readByte(data, 8, 0x44)
			checkEmptyBalance(share)
		}
		check(file.Close())
		check(share.Umount())
	} else if credits.ioCredits != 0 {
		share, err := session.Mount(sharePath)
		if err != nil {
			t.Fatal(err)
		}
		file, err := share.Create(fileName)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := file.WriteAt(contents, fileOffset); err != nil || n != len(contents) {
			t.Fatalf("wrote %d bytes: %v", n, err)
		}
		readback := make([]byte, len(contents))
		if n, err := file.ReadAt(readback, fileOffset); err != nil || n != len(contents) || !bytes.Equal(readback, contents) {
			t.Fatalf("read %d bytes: %v", n, err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := share.Umount(); err != nil {
			t.Fatal(err)
		}
	}
	if err := session.Logoff(); err != nil {
		t.Fatal(err)
	}
	return <-observed
}
