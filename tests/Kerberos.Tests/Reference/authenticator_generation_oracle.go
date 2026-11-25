// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
// GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/authenticator_generation_oracle.go
package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"time"

	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	random := rand.Reader
	defer func() { rand.Reader = random }()
	principal := types.NewPrincipalName(1, "synthetic/user")
	const realm = "EXAMPLE.TEST"
	const maxSequence = 0x3fffffff
	rejectThenMax := []byte{0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff}
	rand.Reader = io.MultiReader(bytes.NewReader(rejectThenMax), random)
	created, err := types.NewAuthenticator(realm, principal)
	check(err)
	if created.SeqNumber != maxSequence || created.SubKey.KeyValue != nil {
		panic("unexpected new authenticator sequence or subkey")
	}
	wire, err := created.Marshal()
	check(err)
	var received types.Authenticator
	check(received.Unmarshal(wire))
	if created.Cusec != created.CTime.Nanosecond()/1000 || received.Cusec != created.Cusec ||
		!received.CTime.Equal(created.CTime.Truncate(time.Second)) {
		panic("unexpected constructor or wire timestamp precision")
	}

	var generate func(*types.Authenticator, int32, int) error = (*types.Authenticator).GenerateSeqNumberAndSubKey
	for _, sample := range []struct {
		keyType  int32
		keySize  int
		sequence int64
		samples  []byte
	}{
		{0, 0, 0, []byte{0x80, 0x00, 0x00, 0x00}},
		{-1234, 7, 1, []byte{0xc0, 0x00, 0x00, 0x01}},
		{17, 16, maxSequence, rejectThenMax},
		{18, 32, maxSequence - 1, []byte{0xff, 0xff, 0xff, 0xfe}},
	} {
		a := types.Authenticator{
			AVNO: 5, CRealm: realm, CName: principal,
			CTime: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), Cusec: 123456,
			Cksum:             types.Checksum{CksumType: 7, Checksum: []byte{0x11}},
			SubKey:            types.EncryptionKey{KeyType: 19, KeyValue: []byte{0x42}},
			SeqNumber:         1 << 30,
			AuthorizationData: types.AuthorizationData{{ADType: 1, ADData: []byte{0x22}}},
		}
		rand.Reader = io.MultiReader(bytes.NewReader(sample.samples), random)
		check(generate(&a, sample.keyType, sample.keySize))
		if a.SeqNumber != sample.sequence || a.SubKey.KeyType != sample.keyType || len(a.SubKey.KeyValue) != sample.keySize {
			panic("unexpected generated sequence or subkey shape")
		}
		der, err := a.Marshal()
		check(err)
		var decoded types.Authenticator
		check(decoded.Unmarshal(der))
		if decoded.SeqNumber != a.SeqNumber || decoded.SubKey.KeyType != a.SubKey.KeyType ||
			!bytes.Equal(decoded.SubKey.KeyValue, a.SubKey.KeyValue) || decoded.SubKey.KeyValue == nil {
			panic("generated authenticator fields changed after DER round trip")
		}

		// Write only deterministic placeholder bytes to the fixture.
		a.SubKey.KeyValue = make([]byte, sample.keySize)
		der, err = a.Marshal()
		check(err)
		fmt.Printf("%d\t%d\t%d\t%X\n", sample.keyType, sample.keySize, sample.sequence, der)
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
