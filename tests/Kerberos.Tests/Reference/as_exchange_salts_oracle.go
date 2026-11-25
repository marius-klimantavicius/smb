// Run from gokrb5 v8.4.4 at 47cd2e7744531465a983bf457bac38e6ad8f4684 to generate as-exchange-salts.txt.
package main

import (
	"crypto/sha256"
	"fmt"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	const password = "fixture-pässword"
	defaultSalt := types.NewPrincipalName(1, "alice").GetSalt("PA.TEST")
	profiles := []int32{
		etypeID.DES3_CBC_SHA1_KD, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA1_96,
		etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192, etypeID.RC4_HMAC,
	}
	for _, id := range profiles {
		profile, err := crypto.GetEtype(id)
		check(err)
		for _, fixture := range []struct{ name, salt string }{
			{"binary", "\x00\xff"}, {"text", "test.Žąsis💡"}, {"absent", defaultSalt}, {"empty", ""},
		} {
			params := profile.GetDefaultStringToKeyParams()
			var parameterBytes []byte
			if params != "" && fixture.name != "absent" {
				params = "00001001"
				parameterBytes = []byte{0, 0, 16, 1}
			}
			key, err := profile.StringToKey(password, fixture.salt, params)
			check(err)
			proof := sha256.Sum256(key)
			clear(key)

			// Mark the salt required to put an explicitly empty GeneralString on the wire.
			var info2 []byte
			if fixture.name == "absent" {
				info2 = marshal(types.ETypeInfo2{{EType: id, S2KParams: parameterBytes}})
			} else {
				type suppliedSalt struct {
					EType     int32  `asn1:"explicit,tag:0"`
					Salt      string `asn1:"explicit,generalstring,tag:1"`
					S2KParams []byte `asn1:"explicit,optional,tag:2"`
				}
				info2 = marshal([]suppliedSalt{{id, fixture.salt, parameterBytes}})
			}
			fmt.Printf("%d %s %d %x %x\n", id, fixture.name, patype.PA_ETYPE_INFO2, info2, proof)

			if id == etypeID.DES3_CBC_SHA1_KD || id == etypeID.RC4_HMAC {
				var salt []byte
				if fixture.name != "absent" {
					salt = []byte(fixture.salt)
				}
				info := marshal(types.ETypeInfo{{EType: id, Salt: salt}})
				fmt.Printf("%d %s %d %x %x\n", id, fixture.name, patype.PA_ETYPE_INFO, info, proof)
			}
		}
	}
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
