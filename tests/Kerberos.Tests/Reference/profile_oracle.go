// Command profile_oracle emits interoperable gokrb5 cryptographic profile vectors.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/common"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "operations" {
		operations()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "salts" {
		profileSalts()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "hashes" {
		profileHashes()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "checksums" {
		profileChecksums()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "rc4-unicode" {
		profile, err := crypto.GetEtype(23)
		if err != nil {
			panic(err)
		}
		for _, input := range []string{"pássword", "a\U0010FFFF", "a\U0001F600"} {
			key, err := profile.StringToKey(input, "", "")
			if err != nil {
				fmt.Printf("%x error\n", input)
			} else {
				fmt.Printf("%x %x\n", input, key)
			}
		}
		return
	}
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
			nextIV, ciphertext, err := profile.EncryptMessage(key, payload, 11)
			if err != nil {
				panic(err)
			}
			checksum, err := profile.GetChecksumHash(key, payload, 11)
			if err != nil {
				panic(err)
			}
			iv := "-"
			if len(nextIV) != 0 {
				iv = hex.EncodeToString(nextIV)
			}
			fmt.Printf("%d %x %x %x %x %s\n", profileID, key, payload, ciphertext, checksum, iv)
		}
	}
}

type checksumProfile struct{ etype.EType }

func (checksumProfile) GetHashFunc() func() hash.Hash { return sha512.New }
func (checksumProfile) GetHMACBitLength() int         { return 136 }
func (checksumProfile) DeriveKey(key, label []byte) ([]byte, error) {
	if len(key) == 0 {
		return nil, errors.New("empty fixture key")
	}
	return append(bytes.Clone(key), label...), nil
}
func (e checksumProfile) GetChecksumHash(key, data []byte, usage uint32) ([]byte, error) {
	mac := hmac.New(sha256.New, key)
	mac.Write(common.GetUsageKc(usage))
	mac.Write(data)
	return mac.Sum(nil)[:e.GetHMACBitLength()/8], nil
}
func (e checksumProfile) VerifyChecksum(key, data, checksum []byte, usage uint32) bool {
	expected, _ := e.GetChecksumHash(key, data, usage)
	return hmac.Equal(checksum, expected)
}

func profileChecksums() {
	rc4 := crypto.RC4HMAC{}
	custom := checksumProfile{}
	cases := []struct {
		name      string
		profile   etype.EType
		key, data []byte
		usage     uint32
	}{
		{"rc4", rc4, []byte("synthetic key 01"), []byte{0, 0x80, 0xff, 1}, 3},
		{"custom", custom, []byte("fixture"), []byte{0, 0x80, 0xff, 1}, 0x81234567},
		{"custom-long-key", custom, bytes.Repeat([]byte{0x5a}, 140), nil, 0},
	}
	for _, c := range cases {
		tag, err := common.GetChecksumHash(c.data, c.key, c.usage, c.profile)
		if err != nil {
			panic(err)
		}
		profileTag, err := c.profile.GetChecksumHash(c.key, c.data, c.usage)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s %x %x %t %t %t %t\n", c.name, tag, profileTag,
			common.VerifyChecksum(c.key, tag, c.data, c.usage, c.profile),
			common.VerifyChecksum(c.key, profileTag, c.data, c.usage, c.profile),
			c.profile.VerifyChecksum(c.key, c.data, tag, c.usage),
			c.profile.VerifyChecksum(c.key, c.data, profileTag, c.usage))
	}
	fmt.Printf("custom-error %t\n", common.VerifyChecksum(nil, nil, nil, 0, custom))
}

func profileHashes() {
	input := make([]byte, 257)
	for i := range input {
		input[i] = byte(i)
	}
	alternate := []byte{0xff, 0x00, 0x80, 0x42, 0x0a}
	for _, id := range []int32{16, 17, 18, 19, 20, 23} {
		profile, err := crypto.GetEtype(id)
		if err != nil {
			panic(err)
		}
		factory := profile.GetHashFunc()
		first, second := factory(), factory()
		first.Write(input[:63])
		second.Write(alternate[:2])
		first.Write(input[63:128])
		second.Write(alternate[2:])
		first.Write(input[128:])
		digest := first.Sum(nil)
		first.Reset()
		fmt.Printf("%d %x %x %x\n", id, digest, second.Sum(nil), first.Sum(nil))
	}
}

func profileSalts() {
	const password = "pássword-value"
	for _, id := range []int32{16, 17, 18, 19, 20, 23} {
		profile, err := crypto.GetEtype(id)
		if err != nil {
			panic(err)
		}
		for _, input := range []struct{ name, salt, parameters string }{
			{"utf8", "TÉST.雪\x00alice", "-"},
			{"binary", "\x00\xff\x80\xc0\xaf\x00end", "-"},
			{"empty", "", "-"},
			{"binary-explicit", "\x00\xff\x80\xc0\xaf\x00end", "00000002"},
		} {
			if input.name == "binary-explicit" && (id == 16 || id == 23) {
				continue
			}
			parameters := input.parameters
			if parameters == "-" {
				parameters = profile.GetDefaultStringToKeyParams()
			}
			key, err := profile.StringToKey(password, input.salt, parameters)
			if err != nil {
				panic(err)
			}
			salt := hex.EncodeToString([]byte(input.salt))
			if salt == "" {
				salt = "-"
			}
			fmt.Printf("%d %s %s %s %x\n", id, input.name, salt, input.parameters, key)
		}
	}
}

func operations() {
	payload := []byte("a longer and partially filled block")
	label := []byte{0, 0, 0, 11, 0xAA}
	for _, id := range []int32{16, 17, 18, 19, 20, 23} {
		profile, err := crypto.GetEtype(id)
		if err != nil {
			panic(err)
		}
		key, err := profile.StringToKey("password", "TEST.GOKRB5testuser", profile.GetDefaultStringToKeyParams())
		if err != nil {
			panic(err)
		}
		printOperation(id, key, label, payload)
	}
	for _, text := range []string{
		"010101010101010100000000000000000101010101010101",
		"0123456789abcdef0022446688aaccee133457799bbcdff1",
		"133457799bbcdff10123456789abcdef0022446688aaccee",
	} {
		key, err := hex.DecodeString(text)
		if err != nil {
			panic(err)
		}
		printOperation(16, key, label, payload)
	}
}

func printOperation(id int32, key, label, payload []byte) {
	profile, err := crypto.GetEtype(id)
	if err != nil {
		panic(err)
	}
	iv, raw, err := profile.EncryptData(key, payload)
	if err != nil {
		panic(err)
	}
	random, err := profile.DeriveRandom(key, label)
	if err != nil {
		panic(err)
	}
	derived, err := profile.DeriveKey(key, label)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%d %x %x %x %x %x %x %x\n", id, key, label, payload, iv, raw, random, derived)
}
