// Command kerberos_flags_oracle emits protocol messages or batch edits with KerberosFlags.
package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	flagindex "github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

type message interface {
	Marshal() ([]byte, error)
	Unmarshal([]byte) error
}

func main() {
	batches := flag.Bool("batches", false, "emit standalone batch edit fixtures")
	flag.Parse()
	if *batches {
		emitBatches()
		return
	}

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

func emitBatches() {
	for _, test := range []struct {
		name, initial string
		bits          int
		set, unset    []int
	}{
		{"default", "-", 32,
			[]int{flagindex.RenewableOK, flagindex.Forwardable, flagindex.Validate, flagindex.Forwardable},
			[]int{flagindex.RenewableOK, flagindex.Validate, flagindex.RenewableOK}},
		{"partial-byte", "4001000108", 37,
			[]int{36, flagindex.Proxiable, 32, flagindex.Validate, 32},
			[]int{flagindex.Forwardable, 32, flagindex.Validate, 32}},
		{"long-extension", "4001000181021001c380", 73,
			[]int{72, flagindex.Proxiable, 37, 62, 66, 37},
			[]int{72, 32, flagindex.Proxiable, 37, 65, 72}},
		{"empty-default", "-", 32, nil, []int{}},
		{"empty-extension", "4001000181021001c380", 73, []int{}, nil},
	} {
		flags := types.NewKrbFlags()
		if test.initial != "-" {
			data, err := hex.DecodeString(test.initial)
			check(err)
			flags = asn1.BitString{Bytes: data, BitLength: test.bits}
		}
		types.SetFlags(&flags, test.set)
		afterSet := hex.EncodeToString(flags.Bytes)
		if flags.BitLength != test.bits {
			panic("SetFlags changed the bit length")
		}
		types.UnsetFlags(&flags, test.unset)
		if flags.BitLength != test.bits {
			panic("UnsetFlags changed the bit length")
		}
		fmt.Printf("%s %d %s %s %s %s %x\n", test.name, test.bits, test.initial,
			formatIndices(test.set), formatIndices(test.unset), afterSet, flags.Bytes)
	}

	flags := asn1.BitString{Bytes: []byte{0x40, 0, 0, 0, 0x08}, BitLength: 37}
	types.SetFlags(&flags, []int{32, 37, -1})
	if flags.BitLength != 37 || !bytes.Equal(flags.Bytes, []byte{0x40, 0, 0, 0, 0x8c}) {
		panic("SetFlags did not accept a padding index and a negative shift")
	}

	flags.Bytes[4] = 0x88
	func() {
		defer func() {
			if recover() == nil || !bytes.Equal(flags.Bytes, []byte{0x40, 0, 0, 0, 0x08}) {
				panic("UnsetFlags did not stop at the out-of-slice edit")
			}
		}()
		types.UnsetFlags(&flags, []int{32, -1, 40, 36})
	}()
}

func formatIndices(indices []int) string {
	if len(indices) == 0 {
		return "-"
	}
	values := make([]string, len(indices))
	for i, index := range indices {
		values[i] = strconv.Itoa(index)
	}
	return strings.Join(values, ",")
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
