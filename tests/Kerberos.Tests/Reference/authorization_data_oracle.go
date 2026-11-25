// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"fmt"
	"reflect"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	payload := types.AuthorizationDataEntry{ADType: 16500, ADData: []byte{0x00, 0x80, 0xff}}
	empty := types.AuthorizationDataEntry{ADType: 16501, ADData: []byte{}}
	ordered := types.AuthorizationData{payload, empty, {ADType: 16500, ADData: []byte{0xaa}}}
	noEntries := types.AuthorizationData{}

	emit("entry-payload", payload, (*types.AuthorizationDataEntry).Unmarshal)
	emit("entry-empty", empty, (*types.AuthorizationDataEntry).Unmarshal)
	emit("sequence-ordered", ordered, (*types.AuthorizationData).Unmarshal)
	emit("sequence-empty", noEntries, (*types.AuthorizationData).Unmarshal)
	emit("conditional-ordered", types.ADAndOr{ConditionCount: 2, Elements: ordered}, unmarshal)
	emit("conditional-empty", types.ADAndOr{ConditionCount: 0, Elements: noEntries}, unmarshal)

	checksum := types.Checksum{CksumType: -16500, Checksum: []byte{0xaa, 0x55}}
	withIssuer := types.ADKDCIssued{
		ADChecksum: checksum,
		IRealm:     "EXAMPLE.TEST",
		Isname:     types.NewPrincipalName(1, "synthetic/issuer"),
		Elements:   ordered,
	}
	emit("issued-both", withIssuer, (*types.ADKDCIssued).Unmarshal)
	withIssuer.Isname = types.PrincipalName{}
	emit("issued-realm-only", withIssuer, (*types.ADKDCIssued).Unmarshal)
	withIssuer.IRealm = ""
	withIssuer.Isname = types.PrincipalName{NameString: []string{}}
	emit("issued-name-only", withIssuer, (*types.ADKDCIssued).Unmarshal)

	withoutIssuer := types.ADKDCIssued{ADChecksum: types.Checksum{Checksum: []byte{}}, Elements: noEntries}
	emit("issued-absent", withoutIssuer, (*types.ADKDCIssued).Unmarshal)

	// Go omits the zero string when the realm field is optional. Require it here
	// to obtain the DER for an explicitly present empty realm.
	withEmptyRealm := struct {
		ADChecksum types.Checksum          `asn1:"explicit,tag:0"`
		IRealm     string                  `asn1:"generalstring,explicit,tag:1"`
		Elements   types.AuthorizationData `asn1:"explicit,tag:3"`
	}{ADChecksum: withoutIssuer.ADChecksum, Elements: noEntries}
	der, err := asn1.Marshal(withEmptyRealm)
	check(err)
	var decoded types.ADKDCIssued
	check(decoded.Unmarshal(der))
	if !reflect.DeepEqual(decoded, withoutIssuer) {
		panic("unexpected Go value for an explicitly empty realm")
	}
	fmt.Printf("issued-empty-realm\t%X\n", der)
}

func emit[T any](name string, input T, decode func(*T, []byte) error) {
	der, err := asn1.Marshal(input)
	check(err)
	var decoded T
	check(decode(&decoded, der))
	if !reflect.DeepEqual(input, decoded) {
		panic("value changed after decoding: " + name)
	}
	fmt.Printf("%s\t%X\n", name, der)
}

func unmarshal(output *types.ADAndOr, der []byte) error {
	remaining, err := asn1.Unmarshal(der, output)
	if err == nil && len(remaining) != 0 {
		return fmt.Errorf("unexpected trailing bytes: %X", remaining)
	}
	return err
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
