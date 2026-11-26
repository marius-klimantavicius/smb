// Run from gokrb5 v8.4.4 at commit 47cd2e7744531465a983bf457bac38e6ad8f4684 to generate etype-info.txt.
package main

import (
	"fmt"
	"reflect"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	const ascii = "EXAMPLE.TESTalice"
	const unicode = "EXAMPLE.TESTŽąsis💡"
	binary := []byte{0, 255}
	info := types.ETypeInfo{
		{EType: 16, Salt: []byte(ascii)},
		{EType: 17, Salt: []byte(unicode)},
		{EType: 16, Salt: binary},
		{EType: 18},
		{EType: -1, Salt: []byte{}},
	}
	pa := types.PAData{PADataType: patype.PA_ETYPE_INFO, PADataValue: emit("info", info)}
	decoded, err := pa.GetETypeInfo()
	check(err)
	if !reflect.DeepEqual(decoded, info) {
		panic("ETYPE-INFO changed after decoding")
	}
	pa.PADataValue = append(pa.PADataValue, 0xff)
	decoded, err = pa.GetETypeInfo()
	check(err)
	if !reflect.DeepEqual(decoded, info) {
		panic("ETYPE-INFO with trailing data")
	}
	if _, err := pa.GetETypeInfo2(); err == nil {
		panic("expected ETYPE-INFO2 type error")
	}

	info2 := types.ETypeInfo2{
		{EType: 17, Salt: ascii, S2KParams: []byte{0, 0, 16, 0}},
		{EType: 18, Salt: unicode, S2KParams: []byte{128, 0, 255}},
		{EType: 17, Salt: string(binary), S2KParams: []byte{}},
		{EType: 16},
	}
	var entries []asn1.RawValue
	for _, entry := range info2 {
		entries = append(entries, asn1.RawValue{FullBytes: marshal(entry)})
	}
	// The optional Go string field omits its zero value. Require it for the present-empty vector.
	empty := struct {
		EType int32  `asn1:"explicit,tag:0"`
		Salt  string `asn1:"explicit,generalstring,tag:1"`
	}{EType: -1}
	entries = append(entries, asn1.RawValue{FullBytes: marshal(empty)})
	pa = types.PAData{PADataType: patype.PA_ETYPE_INFO2, PADataValue: emit("info2", entries)}
	decoded2, err := pa.GetETypeInfo2()
	check(err)
	if !reflect.DeepEqual(decoded2, append(info2, types.ETypeInfo2Entry{EType: -1})) {
		panic("ETYPE-INFO2 changed after decoding")
	}
	pa.PADataValue = append(pa.PADataValue, 0xff)
	trailing, err := pa.GetETypeInfo2()
	check(err)
	if !reflect.DeepEqual(trailing, decoded2) {
		panic("ETYPE-INFO2 with trailing data")
	}
	if _, err := pa.GetETypeInfo(); err == nil {
		panic("expected ETYPE-INFO type error")
	}
	var emptySequence types.PADataSequence
	hints := types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO}, pa, pa}
	if emptySequence.Contains(0) || hints.Contains(-1) || !hints.Contains(patype.PA_ETYPE_INFO2) {
		panic("unexpected PA-DATA type lookup result")
	}
}

func emit[T any](name string, entries []T) []byte {
	encoded := marshal(entries)
	fmt.Printf("%s %x\n", name, encoded)
	for index, entry := range entries {
		fmt.Printf("%s-%d %x\n", name, index, marshal(entry))
	}
	return encoded
}

func marshal(value any) []byte {
	encoded, err := asn1.Marshal(value)
	check(err)
	return encoded
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
