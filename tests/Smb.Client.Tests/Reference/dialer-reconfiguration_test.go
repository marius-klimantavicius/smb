// Run alongside generate-read-file.go in a disposable copy of go-smb2 v1.1.0.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	"github.com/hirochachacha/go-smb2/internal/ntlm"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/spnego"
)

func TestDialerReconfiguration(t *testing.T) {
	first := &smb.NTLMInitiator{User: "first", Password: "first-password", Domain: "FIXTURE"}
	second := &smb.NTLMInitiator{User: "second", Password: "second-password", Domain: "FIXTURE"}
	template := smb.Negotiator{SpecifiedDialect: w.SMB210, RequireMessageSigning: true}
	dialer := smb.Dialer{Negotiator: template, Initiator: first}
	zero := [16]byte{}
	explicit := [16]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	template = smb.Negotiator{ClientGuid: explicit, SpecifiedDialect: w.SMB202}
	// Go retains its opening credit and adds the peer's NEGOTIATE grant before SESSION_SETUP.
	generated := checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, 126, zero, first)
	if dialer.Negotiator.ClientGuid != zero {
		t.Fatal("generated GUID was stored")
	}

	dialer.MaxCreditBalance = 7
	dialer.Initiator = second
	dialer.Negotiator.SpecifiedDialect = w.SMB202
	dialer.Negotiator.RequireMessageSigning = false
	dialer.Negotiator.ClientGuid = explicit
	checkReconfiguredDial(t, &dialer, w.SMB202, w.SMB2_NEGOTIATE_SIGNING_ENABLED, 5, explicit, second)

	dialer.Negotiator = template
	template.ClientGuid = zero
	checkReconfiguredDial(t, &dialer, w.SMB202, w.SMB2_NEGOTIATE_SIGNING_ENABLED, 5, explicit, second)

	dialer.MaxCreditBalance = 0
	dialer.Negotiator = smb.Negotiator{SpecifiedDialect: w.SMB210, RequireMessageSigning: true}
	dialer.Initiator = first
	regenerated := checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, 126, zero, first)
	if regenerated == generated || dialer.Negotiator.ClientGuid != zero {
		t.Fatal("expected a fresh wire GUID and a zero stored GUID")
	}
	t.Log("The same dialer authenticated four sessions. SMB 2.1 requested 126 credits and required signing. SMB 2.0.2 requested 5 credits and enabled signing. All four LOGOFF exchanges were signed.")
}

func checkReconfiguredDial(t *testing.T, dialer *smb.Dialer, dialect, signing, credits uint16, guid [16]byte,
	account *smb.NTLMInitiator) [16]byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(server.SetDeadline(deadline))
	observed := make(chan [16]byte, 1)
	go func() {
		defer server.Close()
		negotiate := receive(server, w.SMB2_NEGOTIATE)
		request := w.NegotiateRequestDecoder(negotiate.Data())
		if dialects := request.Dialects(); len(dialects) != 1 || dialects[0] != dialect || request.SecurityMode() != signing {
			t.Errorf("negotiate dialects %x, signing mode %d", dialects, request.SecurityMode())
		}
		var wireGuid [16]byte
		copy(wireGuid[:], request.ClientGuid())
		if zero := ([16]byte{}); wireGuid == zero || (guid != zero && wireGuid != guid) {
			t.Errorf("unexpected wire GUID %x", wireGuid)
		}
		reply(server, negotiate, 1, 0, &w.NegotiateResponse{
			SecurityMode: w.SMB2_NEGOTIATE_SIGNING_ENABLED, DialectRevision: dialect,
			MaxTransactSize: 65536, MaxReadSize: 65536, MaxWriteSize: 65536,
			SystemTime: &w.Filetime{}, ServerStartTime: &w.Filetime{},
		})

		setup := receive(server, w.SMB2_SESSION_SETUP)
		initial := w.SessionSetupRequestDecoder(setup.Data())
		if setup.CreditRequest() != credits || initial.SecurityMode() != byte(signing) {
			t.Errorf("session setup requested %d credits, signing mode %d", setup.CreditRequest(), initial.SecurityMode())
		}
		token, err := spnego.DecodeNegTokenInit(initial.SecurityBuffer())
		check(err)
		acceptor := ntlm.NewServer("FIXTURE")
		acceptor.AddAccount(account.User, account.Password)
		challenge, err := acceptor.Challenge(token.MechToken)
		check(err)
		challengeToken, err := spnego.EncodeNegTokenResp(1, spnego.NlmpOid, challenge, nil)
		check(err)
		reply(server, setup, 1, erref.STATUS_MORE_PROCESSING_REQUIRED, &w.SessionSetupResponse{
			PacketHeader: w.PacketHeader{SessionId: 13}, SecurityBuffer: challengeToken,
		})

		setup = receive(server, w.SMB2_SESSION_SETUP)
		final := w.SessionSetupRequestDecoder(setup.Data())
		if final.SecurityMode() != byte(signing) {
			t.Errorf("final session setup signing mode %d", final.SecurityMode())
		}
		authenticate, err := spnego.DecodeNegTokenResp(final.SecurityBuffer())
		check(err)
		check(acceptor.Authenticate(authenticate.ResponseToken))
		sign := hmac.New(sha256.New, acceptor.Session().SessionKey())
		reply(server, setup, 1, 0, &w.SessionSetupResponse{})

		logoff := receive(server, w.SMB2_LOGOFF)
		signature := append([]byte(nil), logoff.Signature()...)
		logoff.SetSignature(make([]byte, 16))
		sign.Write(logoff)
		if logoff.Flags()&w.SMB2_FLAGS_SIGNED == 0 || !hmac.Equal(signature, sign.Sum(nil)[:16]) {
			t.Error("invalid LOGOFF signature")
		}
		response := &w.LogoffResponse{PacketHeader: w.PacketHeader{
			Flags: w.SMB2_FLAGS_SERVER_TO_REDIR | w.SMB2_FLAGS_SIGNED, MessageId: logoff.MessageId(),
			SessionId: logoff.SessionId(), CreditRequestResponse: 1,
		}}
		frame := make([]byte, 4+response.Size())
		binary.BigEndian.PutUint32(frame, uint32(response.Size()))
		response.Encode(frame[4:])
		sign.Reset()
		sign.Write(frame[4:])
		w.PacketCodec(frame[4:]).SetSignature(sign.Sum(nil))
		_, err = server.Write(frame)
		check(err)
		observed <- wireGuid
	}()

	session, err := dialer.Dial(client)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Logoff(); err != nil {
		t.Fatal(err)
	}
	return <-observed
}
