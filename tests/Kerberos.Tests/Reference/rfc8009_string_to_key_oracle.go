// Command rfc8009_string_to_key_oracle exercises the pinned public helper family.
package main

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/rfc8009"
)

type recordingProfile struct {
	crypto.Aes128CtsHmacSha256128
	id    int32
	calls []string
	err   error
}

func (p *recordingProfile) GetETypeID() int32 { return p.id }
func (*recordingProfile) GetKeyByteSize() int { return 73 }

func (p *recordingProfile) GetHashFunc() func() hash.Hash {
	p.calls = append(p.calls, "hash")
	return sha512.New
}

func (p *recordingProfile) RandomToKey(seed []byte) []byte {
	p.calls = append(p.calls, "random-to-key")
	key := bytes.Clone(seed)
	slices.Reverse(key)
	return append(key, 0xa5)
}

func (p *recordingProfile) DeriveKey(key, label []byte) ([]byte, error) {
	p.calls = append(p.calls, "derive-key")
	if p.err != nil {
		return nil, p.err
	}
	return append(bytes.Clone(key), label...), nil
}

func main() {
	for _, test := range []struct{ name, salt string }{
		{"Custom\x00ÉTYPE", "\xff\x00\x80salt"},
		{"\xff\x00\x80", "\x00\xff"},
		{"", ""},
	} {
		fmt.Printf("salt %s %s %x\n", field(test.name), field(test.salt), rfc8009.GetSaltP(test.salt, test.name))
	}

	rfcSalt := "\x10\xdf\x9d\xd7\x83\xe5\xbc\x8a\xce\xa1\x73\x0e\x74\x35\x5f\x61ATHENA.MIT.EDUraeburn"
	for _, test := range []struct {
		kind           string
		id             int32
		iterations     int
		password, salt string
	}{
		{"builtin", 19, 32768, "password", rfc8009.GetSaltP(rfcSalt, "aes128-cts-hmac-sha256-128")},
		{"builtin", 20, 32768, "password", rfc8009.GetSaltP(rfcSalt, "aes256-cts-hmac-sha384-192")},
		{"builtin", 19, 10, "páss\x00🔑", "\xff\x00\x80salt"},
		{"builtin", 20, 0, "", ""},
		{"builtin", 20, -1, "", ""},
		{"custom", -8009, 3, strings.Repeat("páss\x00🔑", 16), "\xff\x00\x80salt"},
		{"custom", 20, 2, "password", "\x00\xff"},
	} {
		profile, err := crypto.GetEtype(test.id)
		custom := &recordingProfile{id: test.id}
		if test.kind == "custom" {
			profile = custom
		} else if err != nil {
			panic(err)
		}
		seed := rfc8009.StringToPBKDF2(test.password, test.salt, test.iterations, profile)
		custom.calls = nil
		key, err := rfc8009.StringToKeyIter(test.password, test.salt, test.iterations, profile)
		check(err)
		checkCallbacks(custom, test.kind)
		if test.iterations >= 0 {
			custom.calls = nil
			parsed, err := rfc8009.StringToKey(test.password, test.salt, fmt.Sprintf("%08X", test.iterations), profile)
			check(err)
			checkCallbacks(custom, test.kind)
			if !bytes.Equal(key, parsed) {
				panic("the composition helpers produced different keys")
			}
		}
		fmt.Printf("%s %d %d %s %s %x %x\n", test.kind, test.id, test.iterations, field(test.password), field(test.salt), seed, key)
	}

	profile := &recordingProfile{id: -8009}
	for _, parameters := range []string{"", "1234", "0000000G"} {
		if key, err := rfc8009.StringToKey("password", "salt", parameters, profile); key != nil || err == nil || len(profile.calls) != 0 {
			panic("malformed parameters reached the profile")
		}
	}
	profile.err = errors.New("synthetic derivation error")
	if key, err := rfc8009.StringToKeyIter("password", "salt", 1, profile); key != nil || err != profile.err {
		panic("derivation error was lost")
	}
}

func field(value string) string {
	if value == "" {
		return "-"
	}
	return fmt.Sprintf("%x", value)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func checkCallbacks(p *recordingProfile, kind string) {
	if kind == "custom" && !slices.Equal(p.calls, []string{"hash", "random-to-key", "derive-key"}) {
		panic(fmt.Sprintf("unexpected callbacks %v", p.calls))
	}
}
