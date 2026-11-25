// Command messages_wire_oracle compares ordinary message codec edge cases.
// Run from the pinned gokrb5 v8 module directory.
package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	stamp := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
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
