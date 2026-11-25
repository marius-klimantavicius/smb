// Generate protected-message-bodies.txt from the pinned gokrb5 v8 module.
package main

import (
	"fmt"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

type explicitBody struct {
	UserData       []byte            `asn1:"explicit,tag:0"`
	Timestamp      time.Time         `asn1:"generalized,optional,explicit,tag:1"`
	Usec           int               `asn1:"explicit,tag:2"`
	SequenceNumber int64             `asn1:"explicit,tag:3"`
	SAddress       types.HostAddress `asn1:"explicit,tag:4"`
	RAddress       types.HostAddress `asn1:"optional,explicit,tag:5"`
}

type explicitSafe struct {
	PVNO     int            `asn1:"explicit,tag:0"`
	MsgType  int            `asn1:"explicit,tag:1"`
	SafeBody explicitBody   `asn1:"explicit,tag:2"`
	Cksum    types.Checksum `asn1:"explicit,tag:3"`
}

func main() {
	stamp := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	address := types.HostAddress{AddrType: 2, Address: []byte{192, 0, 2, 1}}
	body := messages.EncKrbPrivPart{UserData: []byte("hello"), Timestamp: stamp, SAddress: address}
	checksum := types.Checksum{CksumType: 1, Checksum: []byte("1234")}
	key := types.EncryptionKey{KeyType: 17, KeyValue: []byte("0123456789abcdef")}

	fmt.Println("# gokrb5 47cd2e7744531465a983bf457bac38e6ad8f4684")
	fmt.Println("# Case, plaintext DER from KRBPriv.EncryptEncPart, DER from asn1.Marshal(KRBSafe) with its application tag.")
	for _, tc := range []struct {
		name         string
		microseconds int
		sequence     int64
	}{
		{"omitted", 0, 0},
		{"nonzero-microseconds", 7, 0},
		{"nonzero-sequence", 0, 7},
		{"nonzero-both", 7, 7},
	} {
		body.Usec, body.SequenceNumber = tc.microseconds, tc.sequence
		priv := messages.NewKRBPriv(body)
		check(priv.EncryptEncPart(key))
		plain, err := crypto.DecryptEncPart(priv.EncPart, key, keyusage.KRB_PRIV_ENCPART)
		check(err)

		safe := messages.KRBSafe{PVNO: 5, MsgType: 20, SafeBody: messages.KRBSafeBody(body), Cksum: checksum}
		encoded, err := asn1.Marshal(safe)
		check(err)
		safeDER := asn1tools.AddASNAppTag(encoded, asnAppTag.KRBSafe)
		check(new(messages.KRBSafe).Unmarshal(safeDER))
		fmt.Printf("%s %x %x\n", tc.name, plain, safeDER)
	}

	body.Usec, body.SequenceNumber = 0, 0
	encoded, err := asn1.Marshal(explicitBody(body))
	check(err)
	plain := asn1tools.AddASNAppTag(encoded, asnAppTag.EncKrbPrivPart)
	check(new(messages.EncKrbPrivPart).Unmarshal(plain))
	encoded, err = asn1.Marshal(explicitSafe{5, 20, explicitBody(body), checksum})
	check(err)
	safeDER := asn1tools.AddASNAppTag(encoded, asnAppTag.KRBSafe)
	check(new(messages.KRBSafe).Unmarshal(safeDER))
	fmt.Println("# Go ASN.1 control with both integer fields required to produce explicit zero values.")
	fmt.Printf("present-zero %x %x\n", plain, safeDER)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
