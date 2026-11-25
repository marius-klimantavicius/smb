// Command pac_claims_oracle emits a PAC claims fixture with upstream HPACK compression.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/pac"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"golang.org/x/net/http2/hpack"
)

func main() {
	source, err := hex.DecodeString(testdata.MarshaledPAC_ClientClaimsInfoStr)
	if err != nil {
		panic(err)
	}
	const prefixLen = 52
	data := source[prefixLen : prefixLen+binary.LittleEndian.Uint32(source[20:24])]
	compressed := hpack.AppendHuffmanString(nil, string(data))
	padding := (8 - (prefixLen+len(compressed))%8) % 8
	out := make([]byte, prefixLen+len(compressed)+padding)
	copy(out, source[:prefixLen])
	copy(out[prefixLen:], compressed)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(out)-16))
	binary.LittleEndian.PutUint32(out[20:24], uint32(len(compressed)))
	binary.LittleEndian.PutUint16(out[28:30], 4)
	binary.LittleEndian.PutUint32(out[48:52], uint32(len(compressed)))
	var actual pac.ClientClaimsInfo
	if err := actual.Unmarshal(out); err != nil {
		panic(err)
	}
	fmt.Printf("%x\n", out)
}
