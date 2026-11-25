// Run from the pinned gokrb5 v8.4.4 module to generate password-keys.txt.
package main

import (
	"fmt"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/types"
)

type info2Entry struct {
	Type       int32  `asn1:"explicit,tag:0"`
	Salt       string `asn1:"explicit,generalstring,tag:1"`
	Parameters []byte `asn1:"explicit,optional,tag:2"`
}

func main() {
	const password = "fixture-pässword"
	const realm = "PA.TËST"
	const des3, aes128, aes256, sha256, sha384, rc4, unsupported = 16, 17, 18, 19, 20, 23, 24
	principal := types.NewPrincipalName(1, "alice/service")
	salt := "\x00\xffsalt"
	two := []byte{0, 0, 0, 2}
	three := []byte{0, 0, 0, 3}
	malformedInfo := types.PAData{PADataType: patype.PA_ETYPE_INFO, PADataValue: []byte{0x30, 0x01, 0x30}}
	malformedInfo2 := types.PAData{PADataType: patype.PA_ETYPE_INFO2, PADataValue: []byte{0x30, 0x01, 0x30}}
	ignored := types.PAData{PADataType: patype.PA_ENC_TIMESTAMP, PADataValue: []byte{0xff}}

	emit := func(name, password string, initial int32, data ...types.PAData) {
		key, profile, err := crypto.GetKeyFromPassword(password, principal, realm, initial, data)
		var selected int32
		if profile != nil {
			selected = profile.GetETypeID()
		}
		message := "-"
		if err != nil {
			message = err.Error()
		}
		fmt.Printf("%s\t%x\t%d\t%x\t%d\t%d\t%x\t%s\n",
			name, password, initial, marshal(data), selected, key.KeyType, key.KeyValue, message)
	}
	check := func(name string, initial int32, data ...types.PAData) {
		emit(name, password, initial, data...)
	}

	for _, id := range []int32{des3, aes128, aes256, sha256, sha384, rc4} {
		check(fmt.Sprintf("default-%d", id), id)
	}
	emit("empty-password", "", aes128)
	check("ignored-pa", aes128, ignored)
	check("pw-salt-binary", aes128, pwSalt(salt))
	check("last-pw-salt", sha256, pwSalt("first"), pwSalt(salt))
	check("last-pw-salt-empty", aes128, pwSalt(salt), pwSalt(""))
	check("info-binary-first", des3, info(
		types.ETypeInfoEntry{EType: des3, Salt: []byte(salt)},
		types.ETypeInfoEntry{EType: unsupported, Salt: []byte("second")}))
	check("info-absent-salt", aes128, pwSalt(salt), info(types.ETypeInfoEntry{EType: aes128}))
	check("info2-binary-first-zero-iterations", sha384, info2(
		info2Entry{sha384, salt, []byte{0, 0, 0, 0}},
		info2Entry{unsupported, "second", two}))
	check("info2-empty-salt", aes128, pwSalt(salt), info2(info2Entry{aes128, "", nil}))
	check("info2-absent-salt", aes128, pwSalt(salt), pa(patype.PA_ETYPE_INFO2,
		types.ETypeInfo2{{EType: aes128, S2KParams: two}}))
	check("info2-short-parameters", aes128, info2(info2Entry{aes128, salt, []byte{0, 0, 2}}))
	check("info2-long-parameters", aes128, info2(info2Entry{aes128, salt, append([]byte{0}, two...)}))

	check("initial-default-after-profile-switch", aes128, info2(info2Entry{sha256, salt, nil}))
	check("sha2-default-after-profile-switch", sha384, info2(info2Entry{aes256, salt, nil}))
	check("later-different-profile-wins", aes128, info2(info2Entry{sha256, "a", two}),
		info(types.ETypeInfoEntry{EType: aes256, Salt: []byte(salt)}))
	check("original-profile-hint-keeps-selected-profile", aes128, info2(info2Entry{sha256, salt, two}),
		info2(info2Entry{aes128, "test.Žąsis", three}))
	check("pw-salt-after-info2-keeps-parameters", aes128, info2(info2Entry{sha256, "first", two}), pwSalt(salt))
	check("info-after-info2-keeps-parameters", aes128, info2(info2Entry{sha256, "first", two}),
		info(types.ETypeInfoEntry{EType: aes128, Salt: []byte(salt)}))
	check("short-parameters-keep-previous", aes128, info2(info2Entry{aes128, "a", two}),
		info2(info2Entry{aes128, salt, []byte{3}}))
	check("non-aes-to-aes-with-parameters", des3, info2(info2Entry{aes128, salt, two}))
	check("rc4-ignores-salt-and-parameters", aes128, info2(info2Entry{rc4, salt, []byte{0xff, 0xff, 0xff, 0xff}}))

	check("unsupported-initial", unsupported, info2(info2Entry{aes128, salt, two}))
	check("unsupported-first-info", aes128, info(types.ETypeInfoEntry{EType: unsupported},
		types.ETypeInfoEntry{EType: aes128}))
	check("unsupported-selected", aes128, info2(info2Entry{sha256, salt, two}),
		info2(info2Entry{unsupported, salt, nil}), info2(info2Entry{aes256, salt, two}))
	check("malformed-info", aes128, malformedInfo)
	check("malformed-info-after-info2", aes128, info2(info2Entry{sha256, salt, two}), malformedInfo)
	check("malformed-info2-after-selection", aes128, info2(info2Entry{sha256, salt, two}), malformedInfo2)
	check("des3-with-parameters", des3, info2(info2Entry{des3, salt, two}))
	check("des3-with-initial-aes-default", aes128, info2(info2Entry{des3, salt, nil}))
	check("aes-sha1-without-parameters", des3, info2(info2Entry{aes128, salt, nil}))
	check("aes-sha2-without-parameters", rc4, info2(info2Entry{sha256, salt, nil}))
	emit("rc4-password-encoding-error", "fixture💡", rc4, pwSalt(salt))
}

func pwSalt(salt string) types.PAData {
	return types.PAData{PADataType: patype.PA_PW_SALT, PADataValue: []byte(salt)}
}

func info(entries ...types.ETypeInfoEntry) types.PAData {
	return pa(patype.PA_ETYPE_INFO, entries)
}

func info2(entries ...info2Entry) types.PAData {
	return pa(patype.PA_ETYPE_INFO2, entries)
}

func pa(typ int32, value any) types.PAData {
	return types.PAData{PADataType: typ, PADataValue: marshal(value)}
}

func marshal(value any) []byte {
	encoded, err := asn1.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}
