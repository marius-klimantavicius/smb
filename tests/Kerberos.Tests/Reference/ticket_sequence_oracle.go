// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
// go -C /path/to/gokrb5/v8 run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/ticket_sequence_oracle.go
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	encoded, err := hex.DecodeString(testdata.MarshaledKRB5ticket)
	check(err)
	var fixture messages.Ticket
	check(fixture.Unmarshal(encoded))
	short := syntheticEnvelope(74, 0x01)
	long := syntheticEnvelope(75, 0x02)
	ordered := []messages.Ticket{long, fixture, short}
	for _, sample := range []struct {
		name    string
		tickets []messages.Ticket
	}{
		{"nil", nil},
		{"empty", []messages.Ticket{}},
		{"fixture", []messages.Ticket{fixture}},
		{"length-127", []messages.Ticket{short}},
		{"length-128", []messages.Ticket{long}},
		{"ordered", ordered},
	} {
		raw, err := messages.MarshalTicketSequence(sample.tickets)
		check(err)
		fmt.Printf("%s\t%d\t%t\t%d\t%s\t%s\n", sample.name, raw.Class, raw.IsCompound, raw.Tag,
			describeBytes(raw.Bytes), describeBytes(raw.FullBytes))
		if sample.name == "nil" || sample.name == "fixture" {
			der, err := asn1.Marshal(raw)
			check(err)
			fmt.Printf("%s-default\t%X\n", sample.name, der)
		}
	}

	raw, err := messages.MarshalTicketSequence(ordered)
	check(err)
	raw.Tag = 11
	der, err := asn1.Marshal(raw)
	check(err)
	fmt.Printf("retagged\t%X\n", der)
	raw.FullBytes = []byte{0x05, 0x00}
	der, err = asn1.Marshal(raw)
	check(err)
	fmt.Printf("with-full-bytes\t%X\n", der)

	body := messages.KDCReqBody{
		KDCOptions: asn1.BitString{Bytes: make([]byte, 4), BitLength: 32},
		Realm:      "TEST",
		Till:       time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
		Nonce:      42,
		EType:      []int32{17},
	}
	der, err = body.Marshal()
	check(err)
	fmt.Printf("kdc-empty\t%X\n", der)
	body.AdditionalTickets = ordered
	der, err = body.Marshal()
	check(err)
	fmt.Printf("kdc-ordered\t%X\n", der)
}

func syntheticEnvelope(length int, marker byte) messages.Ticket {
	return messages.Ticket{
		TktVNO:  5,
		Realm:   "TEST",
		SName:   types.NewPrincipalName(1, "svc"),
		EncPart: types.EncryptedData{EType: 17, KVNO: 1, Cipher: bytes.Repeat([]byte{marker}, length)},
	}
}

func describeBytes(data []byte) string {
	if data == nil {
		return "nil"
	}
	return fmt.Sprintf("%X", data)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
