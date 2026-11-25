// Command messages_wire_oracle compares ordinary message codec edge cases.
// Run from the pinned gokrb5 v8 module directory.
package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	stamp := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	emitASFactories(stamp)
	emitAPRequests(stamp)
	cfg := config.New()
	cfg.LibDefaults.NoAddresses = true
	cfg.LibDefaults.TicketLifetime = 8 * time.Hour
	cfg.LibDefaults.RenewLifetime = 3 * time.Hour
	cfg.LibDefaults.DefaultTktEnctypeIDs = []int32{17}
	req, err := messages.NewASReqForChgPasswd("AUDIT.TEST", cfg, types.NewPrincipalName(1, "alice"))
	check(err)
	// Normalize the clock and nonce while retaining the constructor's renewal interval.
	req.ReqBody.RTime = stamp.Add(req.ReqBody.RTime.Sub(req.ReqBody.Till))
	req.ReqBody.Till, req.ReqBody.Nonce = stamp, 42
	emit("as-password-empty-pa", req.Marshal)
	req.PAData = nil
	emit("as-password-absent-pa", req.Marshal)

	var ticket messages.Ticket
	check(ticket.Unmarshal(fromHex(testdata.MarshaledKRB5ticket)))
	tickets := []messages.Ticket{ticket, ticket}
	raw, err := messages.MarshalTicketSequence(tickets)
	check(err)
	fmt.Printf("ticket-sequence-shape\t%d,%t,%d\n", raw.Class, raw.IsCompound, raw.Tag)
	fmt.Printf("ticket-sequence\t%x\n", raw.Bytes)
	req.ReqBody.AdditionalTickets = tickets
	emit("request-body-with-tickets", req.ReqBody.Marshal)

	reply26 := fromHex(testdata.MarshaledKRB5enc_kdc_rep_part)
	reply26[0] = 0x7a // The fixture has tag 25. Both reply tags carry the same fields.
	var part messages.EncKDCRepPart
	check(part.Unmarshal(reply26))
	fmt.Printf("reply-part-input\t%x\n", reply26)
	emit("reply-part-reencoded", part.Marshal)

	key := types.EncryptionKey{KeyType: 17, KeyValue: []byte("0123456789abcdef")}
	for _, number := range []int{0, 7} {
		body := messages.EncKrbPrivPart{
			UserData: []byte("hello"), Timestamp: stamp, Usec: number, SequenceNumber: int64(number),
			SAddress: types.HostAddress{AddrType: 2, Address: []byte{192, 0, 2, 1}},
		}
		priv := messages.NewKRBPriv(body)
		check(priv.EncryptEncPart(key))
		plain, err := crypto.DecryptEncPart(priv.EncPart, key, keyusage.KRB_PRIV_ENCPART)
		check(err)
		fmt.Printf("priv-part-%d\t%x\n", number, plain)
	}

	errorDER := fromHex(testdata.MarshaledKRB5error)
	var apReply messages.APRep
	err = apReply.Unmarshal(errorDER)
	var protocolError messages.KRBError
	if !errors.As(err, &protocolError) {
		panic(fmt.Sprintf("APRep.Unmarshal: expected KRBError, got %T", err))
	}
	fmt.Printf("ap-reply-error-input\t%x\n", errorDER)
	fmt.Printf("ap-reply-error-code\t%d\n", protocolError.ErrorCode)

	var cred messages.KRBCred
	check(cred.Unmarshal(fromHex(testdata.MarshaledKRB5cred)))
	credentialPart := fromHex(testdata.MarshaledKRB5enc_cred_part)
	cred.EncPart, err = crypto.GetEncryptedData(credentialPart, key, keyusage.KRB_CRED_ENCPART, 1)
	check(err)
	check(cred.DecryptEncPart(key))
	fmt.Printf("cred-decrypted\t%d entries, nonce %d\n", len(cred.DecryptedEncPart.TicketInfo), cred.DecryptedEncPart.Nouce)
}

func emitAPRequests(stamp time.Time) {
	var cache credentials.CCache
	if len(os.Args) > 1 {
		live, err := credentials.LoadCCache(os.Args[1])
		check(err)
		cache = *live
	} else {
		check(cache.Unmarshal(fromHex(testdata.CCACHE_TEST)))
	}
	for _, entry := range cache.GetEntries() {
		var ticket messages.Ticket
		check(ticket.Unmarshal(entry.Ticket))
		name := "service"
		usage, otherUsage := uint32(keyusage.AP_REQ_AUTHENTICATOR), uint32(keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)
		if ticket.SName.NameString[0] == "krbtgt" {
			name, usage, otherUsage = "tgt", otherUsage, usage
		}
		auth := types.Authenticator{
			AVNO: 5, CRealm: entry.Client.Realm, CName: entry.Client.PrincipalName,
			CTime: stamp, Cusec: 123456, SeqNumber: 42,
		}
		req, err := messages.NewAPReq(ticket, entry.Key, auth)
		check(err)
		wire, err := req.Marshal()
		check(err)
		var decoded messages.APReq
		check(decoded.Unmarshal(wire))
		if decoded.PVNO != 5 || decoded.MsgType != 14 ||
			decoded.APOptions.BitLength != 32 || !bytes.Equal(decoded.APOptions.Bytes, make([]byte, 4)) {
			panic("unexpected AP-REQ header for " + name)
		}
		ticketDER, err := decoded.Ticket.Marshal()
		check(err)
		if !bytes.Equal(ticketDER, entry.Ticket) ||
			decoded.EncryptedAuthenticator.EType != entry.Key.KeyType ||
			decoded.EncryptedAuthenticator.KVNO != ticket.EncPart.KVNO {
			panic("AP-REQ did not preserve the ticket or authenticator metadata for " + name)
		}
		plain, err := crypto.DecryptEncPart(decoded.EncryptedAuthenticator, entry.Key, usage)
		check(err)
		expected, err := auth.Marshal()
		check(err)
		if !bytes.Equal(plain, expected) {
			panic("AP-REQ authenticator differs for " + name)
		}
		if _, err = crypto.DecryptEncPart(decoded.EncryptedAuthenticator, entry.Key, otherUsage); err == nil {
			panic("AP-REQ authenticator accepted the wrong key usage for " + name)
		}
		fmt.Printf("ap-request-%s\t%x\n", name, plain)
	}
}

func emitASFactories(stamp time.Time) {
	const realm = "AUDIT.TEST"
	client := types.NewPrincipalName(1, "alice/admin")
	emitRequest := func(name string, req messages.ASReq, cfg *config.Config) {
		body := &req.ReqBody
		generatedAt := body.Till.Add(-cfg.LibDefaults.TicketLifetime)
		body.Till = stamp.Add(body.Till.Sub(generatedAt))
		if !body.RTime.IsZero() {
			body.RTime = stamp.Add(body.RTime.Sub(generatedAt))
		}
		body.Nonce = 42
		if !cfg.LibDefaults.NoAddresses {
			// Keep the configured addresses and omit this host's interface addresses.
			body.Addresses = body.Addresses[len(body.Addresses)-len(cfg.LibDefaults.ExtraAddresses):]
		}
		emit("as-factory-"+name, req.Marshal)
	}
	cfg := config.New()
	req, err := messages.NewASReqForTGT(realm, cfg, client)
	check(err)
	emitRequest("default-tgt", req, cfg)

	cfg, err = config.NewFromString("[libdefaults]\ndefault_tkt_enctypes = aes128-cts-hmac-sha256-128 unsupported aes128-cts-hmac-sha1-96\n")
	check(err)
	cfg.LibDefaults.KDCDefaultOptions.Bytes = []byte{0x04, 0, 0, 0x10}
	cfg.LibDefaults.Forwardable = true
	cfg.LibDefaults.Canonicalize = true
	cfg.LibDefaults.Proxiable = true
	cfg.LibDefaults.TicketLifetime = 8 * time.Hour
	service := types.NewPrincipalName(3, "HTTP/host.audit.test")
	req, err = messages.NewASReq(realm, cfg, client, service)
	check(err)
	emitRequest("explicit-service", req, cfg)

	cfg.LibDefaults.RenewLifetime = 3 * time.Hour
	cfg.LibDefaults.ExtraAddresses = []net.IP{net.ParseIP("::ffff:198.51.100.7"), net.ParseIP("2001:db8::1")}
	req, err = messages.NewASReqForChgPasswd(realm, cfg, client)
	check(err)
	emitRequest("password-change", req, cfg)

	cfg.LibDefaults.NoAddresses = false
	cfg.LibDefaults.TicketLifetime = 0
	cfg.LibDefaults.RenewLifetime = -time.Hour
	req, err = messages.NewASReq(realm, cfg, client, service)
	check(err)
	emitRequest("with-addresses", req, cfg)

	for _, test := range []struct{ name, enctypes string }{
		{"empty-types", ""},
		{"unknown-types", "unknown-enctype another-unknown-enctype"},
	} {
		cfg, err := config.NewFromString("[libdefaults]\ndefault_tkt_enctypes = " + test.enctypes + "\n")
		check(err)
		if len(cfg.LibDefaults.DefaultTktEnctypeIDs) != 0 {
			panic("expected no configured initial ticket encryption type IDs")
		}
		req, err := messages.NewASReq(realm, cfg, client, service)
		check(err)
		emitRequest(test.name+"-service", req, cfg)
		req, err = messages.NewASReqForTGT(realm, cfg, client)
		check(err)
		emitRequest(test.name+"-tgt", req, cfg)
		req, err = messages.NewASReqForChgPasswd(realm, cfg, client)
		check(err)
		emitRequest(test.name+"-password-change", req, cfg)
	}
}

func emit(label string, marshal func() ([]byte, error)) {
	encoded, err := marshal()
	check(err)
	fmt.Printf("%s\t%x\n", label, encoded)
}

func fromHex(value string) []byte {
	encoded, err := hex.DecodeString(value)
	check(err)
	return encoded
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
