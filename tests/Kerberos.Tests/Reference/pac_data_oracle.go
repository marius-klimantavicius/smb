// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/pac"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	standalone := fromHex(testdata.MarshaledPAC_AD_WIN2K_PAC)
	checkData("pac", standalone)
	var outer, inner types.AuthorizationData
	check(outer.Unmarshal(fromHex(testdata.MarshaledPAC_AuthorizationData_GOKRB5)))
	if len(outer) != 1 || outer[0].ADType != adtype.ADIfRelevant {
		panic("expected one AD-IF-RELEVANT entry")
	}
	check(inner.Unmarshal(outer[0].ADData))
	if len(inner) != 1 || inner[0].ADType != adtype.ADWin2KPAC || !bytes.Equal(inner[0].ADData, standalone) {
		panic("expected the standalone PAC in the authorization data")
	}
	checkData("pac-authorization-data", inner[0].ADData)

	for _, fixture := range []struct {
		name string
		hex  string
	}{
		// Two opaque entries in reverse payload order, with nonzero bytes in the gaps and at the end.
		{"opaque", "0200000000000000" +
			"00010000030000003800000000000000" +
			"01010000050000003000000000000000" +
			"A0A1A2A3A4A5A6A71020304050B0B1B2607080C0C1C2C3C4"},
		{"zero-header", "0000000000000000"},
		{"zero-trailing", "0000000000000000DEADBEEF"},
	} {
		fmt.Printf("%s\t%X\n", fixture.name, checkData(fixture.name, fromHex(fixture.hex)))
	}
}

func checkData(name string, input []byte) []byte {
	var decoded pac.PACType
	if err := decoded.Unmarshal(input); err != nil {
		panic(fmt.Sprintf("%s: %v", name, err))
	}
	if !bytes.Equal(decoded.Data, input) {
		panic(name + ": PAC did not retain the complete input")
	}
	last := len(input) - 1
	input[last] ^= 0xFF
	if decoded.Data[last] != input[last] {
		panic(name + ": PAC data did not alias the caller's input")
	}
	input[last] ^= 0xFF
	return decoded.Data
}

func fromHex(text string) []byte {
	data, err := hex.DecodeString(text)
	check(err)
	return data
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
