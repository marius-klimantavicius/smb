// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"log"

	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/pac"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	standalone := fromHex(testdata.MarshaledPAC_AD_WIN2K_PAC)
	var outer, inner types.AuthorizationData
	check(outer.Unmarshal(fromHex(testdata.MarshaledPAC_AuthorizationData_GOKRB5)))
	check(inner.Unmarshal(outer[0].ADData))
	if outer[0].ADType != adtype.ADIfRelevant || inner[0].ADType != adtype.ADWin2KPAC ||
		!bytes.Equal(inner[0].ADData, standalone) {
		panic("expected the same signed PAC in the authorization data")
	}

	kt := keytab.New()
	check(kt.Unmarshal(fromHex(testdata.KEYTAB_SYSHTTP_TEST_GOKRB5)))
	principal, realm := types.ParseSPNString("sysHTTP@TEST.GOKRB5")
	key, _, err := kt.GetEncryptionKey(principal, realm, 2, 18)
	check(err)
	logger := log.New(io.Discard, "", 0)

	expected := bytes.Clone(standalone)
	clear(expected[764:776]) // AES-256 SHA-1 service signature
	clear(expected[780:796]) // HMAC-MD5 KDC signature
	var checksumInput []byte
	for _, input := range [][]byte{standalone, inner[0].ADData} {
		var decoded pac.PACType
		check(decoded.Unmarshal(input))
		snapshot := decoded.ZeroSigData
		original := bytes.Clone(input)
		if !bytes.Equal(snapshot, original) {
			panic("Unmarshal did not copy the full encoding before processing")
		}
		input[668] ^= 0xFF // Gap after the client buffer.
		if decoded.Data[668] != input[668] || snapshot[668] != original[668] {
			panic("ZeroSigData must be independent of the caller's input and Data")
		}
		input[668] ^= 0xFF
		check(decoded.ProcessPACInfoBuffers(key, logger))
		checksumInput = decoded.ZeroSigData
		if !bytes.Equal(decoded.ZeroSigData, expected) || !bytes.Equal(snapshot, expected) ||
			!bytes.Equal(decoded.Data, original) || !bytes.Equal(input, original) {
			panic("processing must update ZeroSigData in place and leave the encoding intact")
		}
	}

	var failed pac.PACType
	check(failed.Unmarshal(standalone))
	wrongKey := types.EncryptionKey{KeyType: key.KeyType, KeyValue: make([]byte, len(key.KeyValue))}
	if err := failed.ProcessPACInfoBuffers(wrongKey, logger); err == nil ||
		err.Error() != "PAC service checksum verification failed" || !bytes.Equal(failed.ZeroSigData, expected) {
		panic("a service checksum failure must leave the processed bytes visible in Go")
	}
	if err := failed.Unmarshal(standalone[:7]); err == nil || !bytes.Equal(failed.ZeroSigData, standalone[:7]) {
		panic("Go copies the bytes before detecting a truncated header")
	}
	fmt.Printf("%X\n", checksumInput)
}

func fromHex(value string) []byte {
	data, err := hex.DecodeString(value)
	check(err)
	return data
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
