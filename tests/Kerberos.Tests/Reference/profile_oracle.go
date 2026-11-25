// Command profile_oracle emits interoperable gokrb5 cryptographic profile vectors.
package main

import (
	"bytes"
	"crypto/rand"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/crypto"
)

func main() {
	profileIDs := []int32{16, 17, 18, 19, 20, 23}
	payloads := [][]byte{nil, []byte("Kerberos"), []byte("sixteen-char-msg"), []byte("a longer and partially filled block")}
	for _, profileID := range profileIDs {
		profile, err := crypto.GetEtype(profileID)
		if err != nil {
			panic(err)
		}
		key, err := profile.StringToKey("pássword-value", "TEST.GOKRB5testuser", profile.GetDefaultStringToKeyParams())
		if err != nil {
			panic(err)
		}
		for _, payload := range payloads {
			rand.Reader = bytes.NewReader(bytes.Repeat([]byte{0xA5}, profile.GetConfounderByteSize()))
			_, ciphertext, err := profile.EncryptMessage(key, payload, 11)
			if err != nil {
				panic(err)
			}
			checksum, err := profile.GetChecksumHash(key, payload, 11)
			if err != nil {
				panic(err)
			}
			fmt.Printf("%d %x %x %x %x\n", profileID, key, payload, ciphertext, checksum)
		}
	}
}
