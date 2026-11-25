// Copy to internal/ntlm in a disposable go-smb2 v1.1.0 checkout.
package ntlm

import (
	"bytes"
	"crypto/rand"
	"crypto/rc4"
	"encoding/asn1"
	"fmt"
	"testing"

	"github.com/hirochachacha/go-smb2/internal/spnego"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

func protectionSession(client bool, flags uint32, key []byte) *Session {
	clientCipher, err := rc4.NewCipher(sealKey(flags, key, true))
	if err != nil {
		panic(err)
	}
	serverCipher, err := rc4.NewCipher(sealKey(flags, key, false))
	if err != nil {
		panic(err)
	}
	return &Session{
		isClientSide:       client,
		user:               "fixture",
		negotiateFlags:     flags,
		exportedSessionKey: key,
		clientSigningKey:   signKey(flags, key, true),
		serverSigningKey:   signKey(flags, key, false),
		clientHandle:       clientCipher,
		serverHandle:       serverCipher,
		infoMap: map[uint16][]byte{
			MsvAvNbComputerName:  utf16le.EncodeStringToBytes("NODE"),
			MsvAvNbDomainName:    utf16le.EncodeStringToBytes("DOMAIN"),
			MsvAvDnsComputerName: utf16le.EncodeStringToBytes("node.fixture.invalid"),
			MsvAvDnsDomainName:   utf16le.EncodeStringToBytes("fixture.invalid"),
			MsvAvDnsTreeName:     utf16le.EncodeStringToBytes("tree.fixture.invalid"),
		},
	}
}

func TestPortNtlmProtectionOracle(t *testing.T) {
	key := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	message := []byte("healthy NTLM session")
	printBytes := func(label string, data []byte) {
		fmt.Printf("%s %x\n", label, data)
	}

	client := protectionSession(true, defaultFlags, key)
	server := protectionSession(false, defaultFlags, key)
	printBytes("protection-key", client.SessionKey())
	printBytes("protection-message", message)

	tag, next := client.Sum(message, 7)
	if next != 8 {
		t.Fatal(next)
	}
	printBytes("protection-client-sign", tag)
	if ok, next := server.CheckSum(tag, message, 7); !ok || next != 8 {
		t.Fatal("client signature did not verify")
	}

	tag, next = server.Sum(message, 8)
	if next != 9 {
		t.Fatal(next)
	}
	printBytes("protection-server-sign", tag)
	if ok, next := client.CheckSum(tag, message, 8); !ok || next != 9 {
		t.Fatal("server signature did not verify")
	}

	sealed, next := client.Seal([]byte{9, 8}, message, 9)
	if next != 10 {
		t.Fatal(next)
	}
	printBytes("protection-client-signed-message", sealed)
	plain, next, err := server.Unseal([]byte{7}, sealed[2:], 9)
	if err != nil || next != 10 || !bytes.Equal(plain, append([]byte{7}, message...)) {
		t.Fatal("client signed message did not verify")
	}

	sealed, _ = server.Seal(nil, message, 10)
	printBytes("protection-server-signed-message", sealed)
	if received, _, err := client.Unseal(nil, sealed, 10); err != nil || !bytes.Equal(received, message) {
		t.Fatal("server signed message did not verify")
	}
	info := client.InfoMap()
	if client.User() != "fixture" || client.Overhead() != 16 || info.NbComputerName != "NODE" ||
		info.NbDomainName != "DOMAIN" || info.DnsComputerName != "node.fixture.invalid" ||
		info.DnsDomainName != "fixture.invalid" || info.DnsTreeName != "tree.fixture.invalid" {
		t.Fatal("unexpected session metadata")
	}

	encrypting := protectionSession(true, defaultFlags|NTLMSSP_NEGOTIATE_SEAL, key)
	sealed, next = encrypting.Seal(nil, message, 11)
	if next != 12 {
		t.Fatal(next)
	}
	printBytes("protection-sealed-client", sealed)

	const sealingFlags = defaultFlags | NTLMSSP_NEGOTIATE_SEAL
	for _, fromClient := range []bool{true, false} {
		sender := protectionSession(fromClient, sealingFlags, key)
		receiver := protectionSession(!fromClient, sealingFlags, key)
		protected, _ := sender.Seal(nil, message, 11)
		_, next, err := receiver.Unseal(nil, protected, 11)
		if err == nil || err.Error() != "signature mismatch" || next != 0 {
			t.Fatalf("sealed round trip fromClient=%t: sequence %d, error %v", fromClient, next, err)
		}
		fmt.Printf("sealed round trip fromClient=%t: sequence %d, error %v\n", fromClient, next, err)
	}

	legacy := protectionSession(true, NTLMSSP_NEGOTIATE_SIGN|NTLMSSP_NEGOTIATE_DATAGRAM|NTLMSSP_NEGOTIATE_LM_KEY, key)
	tag, next = legacy.Sum(message, 0x11223344)
	if next != 0x11223344 {
		t.Fatal(next)
	}
	printBytes("protection-legacy-datagram-sign", tag)

	unprotected := protectionSession(true, 0, key)
	sealed, next = unprotected.Seal(nil, message, 12)
	if next != 12 {
		t.Fatal(next)
	}
	printBytes("protection-no-flags", sealed)

	savedReader := rand.Reader
	rand.Reader = bytes.NewReader(bytes.Repeat([]byte{0xA1, 0xB2, 0xC3, 0xD4}, 16))
	defer func() { rand.Reader = savedReader }()

	standaloneServer := NewServer("SERV📄")
	standaloneClient := &Client{User: "fixture", Password: "lab-protection-only", Domain: "FIXTURE"}
	standaloneServer.AddAccount(standaloneClient.User, standaloneClient.Password)
	negotiate, err := standaloneClient.Negotiate()
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := standaloneServer.Challenge(negotiate)
	if err != nil {
		t.Fatal(err)
	}
	printBytes("protection-raw-challenge", challenge)

	// Pass a fixed timestamp in a valid challenge AV pair so the client transcript is reproducible.
	timedChallenge := make([]byte, len(challenge)+12)
	copy(timedChallenge, challenge)
	infoOffset := int(le.Uint32(timedChallenge[44:48]))
	le.PutUint16(timedChallenge[40:42], 16)
	le.PutUint16(timedChallenge[42:44], 16)
	le.PutUint16(timedChallenge[infoOffset:], MsvAvTimestamp)
	le.PutUint16(timedChallenge[infoOffset+2:], 8)
	le.PutUint64(timedChallenge[infoOffset+4:], 132537600000000000)
	standaloneServer.cmsg = timedChallenge
	authenticated, err := standaloneClient.Authenticate(timedChallenge)
	if err != nil {
		t.Fatal(err)
	}
	printBytes("protection-timed-challenge", timedChallenge)
	printBytes("protection-raw-authenticate", authenticated)
	if err := standaloneServer.Authenticate(authenticated); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(standaloneServer.Session().SessionKey(), standaloneClient.Session().SessionKey()) {
		t.Fatal("raw session keys differ")
	}
	printBytes("protection-exported-session-key", standaloneServer.Session().SessionKey())

	mechs := []asn1.ObjectIdentifier{spnego.NlmpOid, spnego.KerberosOid}
	initial, err := spnego.EncodeNegTokenInit(mechs, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	initial2, err := spnego.EncodeNegTokenInit2(mechs)
	if err != nil {
		t.Fatal(err)
	}
	completion, err := spnego.EncodeNegTokenResp(0, spnego.NlmpOid, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	challengeResponse, err := spnego.EncodeNegTokenResp(1, spnego.NlmpOid, []byte{4, 5}, []byte{6, 7})
	if err != nil {
		t.Fatal(err)
	}
	printBytes("protection-spnego-initial", initial)
	printBytes("protection-spnego-initial2", initial2)
	printBytes("protection-spnego-completion", completion)
	printBytes("protection-spnego-challenge", challengeResponse)
}
