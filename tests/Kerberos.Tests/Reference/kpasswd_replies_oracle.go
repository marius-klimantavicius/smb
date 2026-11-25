// Generate kpasswd-replies.txt with Go 1.22.2 from the gokrb5 v8.4.4 module.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mathrand "math/rand"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/kadmin"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	// This process generates deterministic fixtures with synthetic keys.
	rand.Reader = mathrand.New(mathrand.NewSource(1))
	sessionKey := types.EncryptionKey{KeyType: etypeID.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("fedcba9876543210")}
	key := types.EncryptionKey{KeyType: etypeID.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	stamp := time.Unix(1700000000, 0).UTC()
	part, err := asn1.Marshal(messages.EncAPRepPart{CTime: stamp, Cusec: 123456})
	check(err)
	encrypted, err := crypto.GetEncryptedData(asn1tools.AddASNAppTag(part, asnAppTag.EncAPRepPart), sessionKey, keyusage.AP_REP_ENCPART, 0)
	check(err)
	app, err := asn1.Marshal(messages.APRep{PVNO: 5, MsgType: msgtype.KRB_AP_REP, EncPart: encrypted})
	check(err)
	app = asn1tools.AddASNAppTag(app, asnAppTag.APREP)
	binaryText := []byte{'a', 0, 0xe9, 0xc3, 0xa9}

	emitPrivate := func(name string, status uint16, text []byte) {
		priv := messages.NewKRBPriv(messages.EncKrbPrivPart{
			UserData:  append(binary.BigEndian.AppendUint16(nil, status), text...),
			Timestamp: stamp,
			SAddress:  types.HostAddress{AddrType: 2, Address: []byte{192, 0, 2, 1}},
		})
		check(priv.EncryptEncPart(key))
		encoded, err := priv.Marshal()
		check(err)
		emit(name, app, encoded, key, status, text)
	}

	for _, status := range []uint16{
		client.KRB5_KPASSWD_SUCCESS, client.KRB5_KPASSWD_MALFORMED, client.KRB5_KPASSWD_HARDERROR,
		client.KRB5_KPASSWD_AUTHERROR, client.KRB5_KPASSWD_SOFTERROR, client.KRB5_KPASSWD_ACCESSDENIED,
		client.KRB5_KPASSWD_BAD_VERSION, client.KRB5_KPASSWD_INITIAL_FLAG_NEEDED,
	} {
		emitPrivate("private", status, []byte("ok"))
	}
	emitPrivate("private-empty", client.KRB5_KPASSWD_SUCCESS, nil)
	emitPrivate("private-binary", client.KRB5_KPASSWD_SUCCESS, binaryText)

	protocolError := messages.KRBError{
		PVNO: 5, MsgType: msgtype.KRB_ERROR, STime: stamp, ErrorCode: errorcode.KRB_ERR_GENERIC,
		Realm: "EXAMPLE.TEST", SName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "kadmin/changepw"),
	}
	for _, tc := range []struct {
		name string
		text []byte
	}{
		{"policy-error", []byte("policy")},
		{"policy-error-binary", binaryText},
	} {
		status := uint16(client.KRB5_KPASSWD_SOFTERROR)
		protocolError.EData = append(binary.BigEndian.AppendUint16(nil, status), tc.text...)
		encoded, err := protocolError.Marshal()
		check(err)
		emit(tc.name, nil, encoded, key, status, tc.text)
	}
}

func emit(name string, app, body []byte, key types.EncryptionKey, status uint16, text []byte) {
	encoded := make([]byte, 6, 6+len(app)+len(body))
	binary.BigEndian.PutUint16(encoded, uint16(cap(encoded)))
	binary.BigEndian.PutUint16(encoded[2:], 1)
	binary.BigEndian.PutUint16(encoded[4:], uint16(len(app)))
	encoded = append(append(encoded, app...), body...)

	var reply kadmin.Reply
	check(reply.Unmarshal(encoded))
	if reply.IsKRBError != (len(app) == 0) || reply.MessageLength != len(encoded) || reply.Version != 1 || reply.APREPLength != len(app) {
		panic("unexpected kadmin reply header")
	}
	if reply.IsKRBError {
		if _, ok := reply.Decrypt(key).(messages.KRBError); !ok {
			panic("expected the protocol error from Decrypt")
		}
	} else {
		check(reply.Decrypt(key))
	}
	if reply.ResultCode != status || !bytes.Equal([]byte(reply.Result), text) {
		panic("unexpected kadmin result")
	}
	fmt.Printf("%s\t%d\t%d\t%d\t%d\t%x\t%x\n", name, reply.MessageLength, reply.Version, reply.APREPLength,
		reply.ResultCode, reply.Result, encoded)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
