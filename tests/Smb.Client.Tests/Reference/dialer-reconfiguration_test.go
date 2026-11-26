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
	defaultCredits := dialCredits{[]uint16{1}, 126, 1, 126, 1, 126}
	smallCredits := dialCredits{[]uint16{1}, 5, 1, 5, 1, 5}
	generated := checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, defaultCredits, zero, first)
	if dialer.Negotiator.ClientGuid != zero {
		t.Fatal("generated GUID was stored")
	}

	dialer.MaxCreditBalance = 7
	dialer.Initiator = second
	dialer.Negotiator.SpecifiedDialect = w.SMB202
	dialer.Negotiator.RequireMessageSigning = false
	dialer.Negotiator.ClientGuid = explicit
	checkReconfiguredDial(t, &dialer, w.SMB202, w.SMB2_NEGOTIATE_SIGNING_ENABLED, smallCredits, explicit, second)

	dialer.Negotiator = template
	template.ClientGuid = zero
	checkReconfiguredDial(t, &dialer, w.SMB202, w.SMB2_NEGOTIATE_SIGNING_ENABLED, smallCredits, explicit, second)

	dialer.MaxCreditBalance = 0
	dialer.Negotiator = smb.Negotiator{SpecifiedDialect: w.SMB210, RequireMessageSigning: true}
	dialer.Initiator = first
	regenerated := checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, defaultCredits, zero, first)
	if regenerated == generated || dialer.Negotiator.ClientGuid != zero {
		t.Fatal("expected a fresh wire GUID and a zero stored GUID")
	}
	t.Log("The same dialer authenticated four sessions. Both SESSION_SETUP requests asked for 126 credits with SMB 2.1 and 5 with SMB 2.0.2. All four LOGOFF exchanges were signed.")
}

func TestDialerCreditRequests(t *testing.T) {
	first := &smb.NTLMInitiator{User: "first", Password: "first-password", Domain: "FIXTURE"}
	for _, tc := range []struct {
		name    string
		balance uint16
		credits dialCredits
	}{
		{"default-several-grants", 0, dialCredits{[]uint16{4}, 123, 3, 121, 2, 120}},
		{"small-several-grants", 7, dialCredits{[]uint16{4}, 2, 2, 1, 1, 1}},
		{"balance-filled", 7, dialCredits{[]uint16{9}, 1, 2, 1, 1, 1}},
		{"wildcard-retry", 7, dialCredits{[]uint16{1, 2}, 3, 2, 2, 1, 2}},
		{"two-wildcards", 7, dialCredits{[]uint16{1, 1, 1}, 3, 2, 2, 1, 2}},
		{"wildcard-retry-zero-grant", 7, dialCredits{[]uint16{2, 0}, 5, 2, 4, 1, 4}},
		{"single-credit", 1, dialCredits{[]uint16{1}, 1, 1, 1, 1, 1}},
		{"zero-credit-challenge", 1, dialCredits{[]uint16{1}, 1, 0, 2, 1, 2}},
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
			checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED, tc.credits, [16]byte{}, first)
			if len(tc.credits.negotiateGrants) > 1 {
				if dialer.Negotiator.SpecifiedDialect != w.SMB210 {
					t.Fatalf("dialer dialect after wildcard: %x", dialer.Negotiator.SpecifiedDialect)
				}
				checkReconfiguredDial(t, &dialer, w.SMB210, w.SMB2_NEGOTIATE_SIGNING_REQUIRED,
					dialCredits{[]uint16{1}, 5, 1, 5, 1, 5}, [16]byte{}, first)
			}
		})
	}
}

type dialCredits struct {
	negotiateGrants []uint16
	initialRequest  uint16
	challengeGrant  uint16
	finalRequest    uint16
	finalGrant      uint16
	logoffRequest   uint16
}

func checkReconfiguredDial(t *testing.T, dialer *smb.Dialer, dialect, signing uint16, credits dialCredits, guid [16]byte,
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
		var messageID uint64
		checkHeader := func(packet w.PacketCodec, request uint16) {
			if packet.MessageId() != messageID || packet.CreditCharge() != 1 || packet.CreditRequest() != request {
				t.Errorf("command %d: message ID %d, charge %d, request %d, expected %d, 1, %d",
					packet.Command(), packet.MessageId(), packet.CreditCharge(), packet.CreditRequest(), messageID, request)
			}
			messageID++
		}
		var wireGuid [16]byte
		for round, grant := range credits.negotiateGrants {
			negotiate := receive(server, w.SMB2_NEGOTIATE)
			checkHeader(negotiate, 1)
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
				MaxTransactSize: 65536, MaxReadSize: 65536, MaxWriteSize: 65536,
				SystemTime: &w.Filetime{}, ServerStartTime: &w.Filetime{},
			})
		}
		messageID = 1 // The pin resets its sequence after successful negotiation, even after a retry.

		setup := receive(server, w.SMB2_SESSION_SETUP)
		checkHeader(setup, credits.initialRequest)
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
			PacketHeader: w.PacketHeader{SessionId: 13}, SecurityBuffer: challengeToken,
		})

		setup = receive(server, w.SMB2_SESSION_SETUP)
		checkHeader(setup, credits.finalRequest)
		final := w.SessionSetupRequestDecoder(setup.Data())
		if final.SecurityMode() != byte(signing) {
			t.Errorf("final session setup signing mode %d", final.SecurityMode())
		}
		authenticate, err := spnego.DecodeNegTokenResp(final.SecurityBuffer())
		check(err)
		check(acceptor.Authenticate(authenticate.ResponseToken))
		sign := hmac.New(sha256.New, acceptor.Session().SessionKey())
		reply(server, setup, credits.finalGrant, 0, &w.SessionSetupResponse{})

		logoff := receive(server, w.SMB2_LOGOFF)
		checkHeader(logoff, credits.logoffRequest)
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
