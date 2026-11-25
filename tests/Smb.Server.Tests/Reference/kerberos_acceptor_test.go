package kerberos_test

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/sonroyaalmerol/go-smb-server/smb/auth"
	"github.com/sonroyaalmerol/go-smb-server/smb/kerberos"
)

type portKerberosExchange struct {
	Name, Username, Realm       string
	Token, Response, SessionKey []byte
}

func TestPortKerberosAcceptor(t *testing.T) {
	host := os.Getenv("SMB_KERBEROS_TEST_HOST")
	if host == "" {
		t.Fatal("SMB_KERBEROS_TEST_HOST must point to the managed test executable")
	}
	kt := newTestKeytab(t)
	keytabBytes, err := kt.Marshal()
	if err != nil {
		t.Fatal("marshal synthetic keytab:", err)
	}
	defer clear(keytabBytes)

	client, server := testPrincipals()
	now := time.Now().UTC().Truncate(time.Second)
	end := now.Add(time.Hour)
	ticket, ticketKey, err := messages.NewTicket(client, testRealm, server, testRealm,
		types.NewKrbFlags(), kt, etypeID.AES256_CTS_HMAC_SHA1_96, 1, now, now, end, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal("issue synthetic ticket:", err)
	}
	defer clear(ticketKey.KeyValue)

	var exchanges []portKerberosExchange
	factory := kerberos.NewServer(kt)
	for i, tc := range []struct {
		name         string
		wrap, subkey bool
	}{
		{"SPNEGO ticket key", true, false},
		{"raw GSS ticket key", false, false},
		{"SPNEGO subkey", true, true},
		{"raw GSS subkey", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initiator, err := types.NewAuthenticator(testRealm, client)
			if err != nil {
				t.Fatal("create authenticator:", err)
			}
			initiator.CTime, initiator.Cusec = now, i
			expectedKey := ticketKey.KeyValue
			if tc.subkey {
				if err := initiator.GenerateSeqNumberAndSubKey(etypeID.AES256_CTS_HMAC_SHA1_96, 32); err != nil {
					t.Fatal("generate initiator subkey:", err)
				}
				expectedKey = initiator.SubKey.KeyValue
				defer clear(expectedKey)
				if subtle.ConstantTimeCompare(expectedKey, ticketKey.KeyValue) == 1 {
					t.Fatal("fixture must use a distinct initiator subkey")
				}
			}
			token := portKerberosToken(t, ticket, ticketKey, initiator, tc.wrap)
			acceptor := factory()
			result, err := acceptor.Accept(t.Context(), token)
			if err != nil {
				t.Fatal("Go acceptor rejected valid fixture:", err)
			}
			if result.Identity == nil || result.Identity.Username != testClient || result.Identity.Domain != testRealm {
				t.Fatal("Go acceptor returned the wrong identity")
			}
			if subtle.ConstantTimeCompare(expectedKey, result.SessionKey) != 1 {
				t.Fatal("Go acceptor selected the wrong key")
			}
			var response spnego.SPNEGOToken
			if err := response.Unmarshal(result.OutputToken); err != nil {
				t.Fatal("decode Go response:", err)
			}
			if !response.Resp || response.NegTokenResp.State() != spnego.NegStateAcceptCompleted ||
				!response.NegTokenResp.SupportedMech.Equal(gssapi.OIDKRB5.OID()) ||
				len(response.NegTokenResp.ResponseToken) != 0 || len(response.NegTokenResp.MechListMIC) != 0 {
				t.Fatal("unexpected Go SPNEGO response")
			}
			if _, err := factory().Accept(t.Context(), token); !errors.Is(err, auth.ErrLogonFailed) {
				t.Fatal("Go acceptor failed to reject a replay")
			}
			exchanges = append(exchanges, portKerberosExchange{
				tc.name, result.Identity.Username, result.Identity.Domain, token, result.OutputToken, result.SessionKey,
			})
		})
	}
	defer func() {
		for _, exchange := range exchanges {
			clear(exchange.SessionKey)
		}
	}()
	if t.Failed() {
		return
	}

	// Match the SPNEGO input in TestAuthenticator_RejectsNTLMMech.
	ntlm := spnego.SPNEGOToken{Init: true, NegTokenInit: spnego.NegTokenInit{
		MechTypes:      []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}},
		MechTokenBytes: []byte("NTLMSSP\x00"),
	}}
	ntlmToken, err := ntlm.Marshal()
	if err != nil {
		t.Fatal("marshal synthetic NTLM mechanism token:", err)
	}

	// Present a fresh authenticator at the managed clock's expired-ticket check.
	expiryAuthenticator, err := types.NewAuthenticator(testRealm, client)
	if err != nil {
		t.Fatal("create authenticator for expired ticket:", err)
	}
	expiryAuthenticator.CTime, expiryAuthenticator.Cusec = end.Add(time.Hour), 0
	expiryToken := portKerberosToken(t, ticket, ticketKey, expiryAuthenticator, true)

	// The synthetic keytab and selected keys travel only through the child's stdin.
	payload, err := json.Marshal(struct {
		Keytab, ExpiryToken, NtlmToken []byte
		Now, End                       time.Time
		Exchanges                      []portKerberosExchange
	}{keytabBytes, expiryToken, ntlmToken, now, end, exchanges})
	if err != nil {
		t.Fatal("encode synthetic fixture:", err)
	}
	defer clear(payload)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "dotnet", host, "--check-go-kerberos-acceptor")
	command.Stdin = bytes.NewReader(payload)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("managed Kerberos checks failed: %v\n%s", err, output)
	}
	t.Log(string(output))
}

func portKerberosToken(t *testing.T, ticket messages.Ticket, key types.EncryptionKey,
	initiator types.Authenticator, wrap bool) []byte {
	t.Helper()
	checksum := make([]byte, 24)
	binary.LittleEndian.PutUint32(checksum, 16)
	binary.LittleEndian.PutUint32(checksum[20:], uint32(gssapi.ContextFlagInteg|gssapi.ContextFlagConf))
	initiator.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: checksum}
	request, err := messages.NewAPReq(ticket, key, initiator)
	if err != nil {
		t.Fatal("create AP request:", err)
	}
	encoded, err := request.Marshal()
	if err != nil {
		t.Fatal("marshal AP request:", err)
	}
	oid, err := asn1.Marshal(gssapi.OIDKRB5.OID())
	if err != nil {
		t.Fatal("marshal Kerberos mechanism:", err)
	}
	header := append(oid, 0x01, 0x00)
	mechanism := asn1tools.AddASNAppTag(append(header, encoded...), 0)
	if !wrap {
		return mechanism
	}
	token := spnego.SPNEGOToken{Init: true, NegTokenInit: spnego.NegTokenInit{
		MechTypes: []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}, MechTokenBytes: mechanism,
	}}
	encoded, err = token.Marshal()
	if err != nil {
		t.Fatal("marshal SPNEGO initiation:", err)
	}
	return encoded
}
