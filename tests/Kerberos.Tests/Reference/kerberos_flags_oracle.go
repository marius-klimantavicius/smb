// Command kerberos_flags_oracle emits protocol messages with extended KerberosFlags.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

type message interface {
	Marshal() ([]byte, error)
	Unmarshal([]byte) error
}

func main() {
	const realm = "FLAGS.TEST"
	stamp := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	service := types.PrincipalName{NameType: 2, NameString: []string{"host", "fixture"}}
	encrypted := types.EncryptedData{EType: 17, Cipher: []byte{1, 2, 3}}
	ticket := messages.Ticket{TktVNO: 5, Realm: realm, SName: service, EncPart: encrypted}

	for _, test := range []struct {
		bits int
		hex  string
	}{
		{32, "40010001"},
		{33, "4001000180"},
		{37, "40010001a0"},
		{40, "4001000101"},
		{64, "4001000181021001"},
		{73, "4001000181021001c380"},
	} {
		data, err := hex.DecodeString(test.hex)
		check(err)
		flags := asn1.BitString{Bytes: data, BitLength: test.bits}
		body := messages.KDCReqBody{
			KDCOptions: flags, Realm: realm, SName: service, Till: stamp, Nonce: 42, EType: []int32{17},
		}

		as := messages.ASReq{KDCReqFields: messages.KDCReqFields{PVNO: 5, MsgType: msgtype.KRB_AS_REQ, ReqBody: body}}
		var decodedAS messages.ASReq
		emit("as-request", flags, &as, &decodedAS, &decodedAS.ReqBody.KDCOptions)

		tgs := messages.TGSReq{KDCReqFields: messages.KDCReqFields{PVNO: 5, MsgType: msgtype.KRB_TGS_REQ, ReqBody: body}}
		var decodedTGS messages.TGSReq
		emit("tgs-request", flags, &tgs, &decodedTGS, &decodedTGS.ReqBody.KDCOptions)

		app := messages.APReq{PVNO: 5, MsgType: msgtype.KRB_AP_REQ, APOptions: flags, Ticket: ticket, EncryptedAuthenticator: encrypted}
		var decodedApp messages.APReq
		emit("ap-request", flags, &app, &decodedApp, &decodedApp.APOptions)

		reply := messages.EncKDCRepPart{
			Key:   types.EncryptionKey{KeyType: 17, KeyValue: bytes.Repeat([]byte{0xa5}, 16)},
			Nonce: 42, Flags: flags, AuthTime: stamp, EndTime: stamp.Add(time.Hour), SRealm: realm, SName: service,
		}
		var decodedReply messages.EncKDCRepPart
		emit("kdc-reply-part", flags, &reply, &decodedReply, &decodedReply.Flags)
	}
}

func emit(name string, expected asn1.BitString, original, decoded message, flags *asn1.BitString) {
	der, err := original.Marshal()
	check(err)
	check(decoded.Unmarshal(der))
	roundTrip, err := decoded.Marshal()
	check(err)
	if !bytes.Equal(der, roundTrip) || flags.BitLength != expected.BitLength || !bytes.Equal(flags.Bytes, expected.Bytes) {
		panic("Go did not round-trip the fixture")
	}

	// The Go flag helpers update their input in place.
	flags.Bytes = append([]byte(nil), flags.Bytes...)
	types.UnsetFlag(flags, 1)
	types.SetFlag(flags, 2)
	modified, err := decoded.Marshal()
	check(err)
	fmt.Printf("%s %d %x %x %x\n", name, expected.BitLength, expected.Bytes, der, modified)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
