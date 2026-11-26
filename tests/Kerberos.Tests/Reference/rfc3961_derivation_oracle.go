// Command rfc3961_derivation_oracle probes the standalone derivation callbacks in gokrb5 v8.4.4.
package main

import (
	"errors"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/crypto/rfc3961"
)

var callbackFailure = errors.New("fixture callback failure")

type derivationProfile struct {
	etype.EType
	seedBits, round, failRound      int
	emptyCiphertext, failDeriveRand bool
	calls                           []string
	ciphertext                      [3]byte
	keyOutput                       [4]byte
}

func (p *derivationProfile) GetCypherBlockBitLength() int {
	p.calls = append(p.calls, "block")
	return 17
}

func (p *derivationProfile) GetKeySeedBitLength() int {
	p.calls = append(p.calls, "seed")
	return p.seedBits
}

func (p *derivationProfile) EncryptData(key, data []byte) ([]byte, []byte, error) {
	p.calls = append(p.calls, fmt.Sprintf("encrypt:%X:%X", key, data))
	p.round++
	p.ciphertext = [3]byte{byte(0xa0 + p.round), byte(p.round), byte(0x80 + p.round)}
	var err error
	if p.round == p.failRound {
		err = callbackFailure
	}
	ciphertext := p.ciphertext[:]
	if p.emptyCiphertext {
		ciphertext = nil
	}
	return []byte{0xfe}, ciphertext, err
}

func (p *derivationProfile) DeriveRandom(key, label []byte) ([]byte, error) {
	p.calls = append(p.calls, fmt.Sprintf("derive:%X:%X", key, label))
	if p.failDeriveRand {
		return []byte{0xa6, 0, 0xff}, callbackFailure
	}
	return []byte{0xa6, 0, 0xff}, nil
}

func (p *derivationProfile) RandomToKey(seed []byte) []byte {
	p.calls = append(p.calls, fmt.Sprintf("random-to-key:%X", seed))
	p.keyOutput = [4]byte{0x11, 0x22, 0x33, 0x44}
	return p.keyOutput[:]
}

func main() {
	key := []byte{9, 0x80, 0}
	label := []byte{0, 0xff, 0x80}
	for _, fixture := range []struct {
		name    string
		profile *derivationProfile
	}{
		{"random", &derivationProfile{seedBits: 57}},
		{"zero-seed", &derivationProfile{seedBits: 7, emptyCiphertext: true}},
		{"first-error", &derivationProfile{seedBits: 57, failRound: 1}},
		{"feedback-error", &derivationProfile{seedBits: 57, failRound: 2}},
	} {
		p := fixture.profile
		out, err := rfc3961.DeriveRandom(key, label, p)
		fmt.Printf("%s seed=%x error=%t calls=%v\n", fixture.name, out, err == callbackFailure, p.calls)
		if fixture.name == "random" {
			out[len(out)-1] = 0
			fmt.Printf("ciphertext after changing seed=%x\n", p.ciphertext)
		}
	}
	for _, fail := range []bool{false, true} {
		p := &derivationProfile{failDeriveRand: fail}
		out, err := rfc3961.DeriveKey(key, label, p)
		ownsKeyBuffer := len(out) > 0 && &out[0] == &p.keyOutput[0]
		fmt.Printf("key=%x nil=%t error=%t profile-buffer=%t calls=%v\n", out, out == nil,
			err == callbackFailure, ownsKeyBuffer, p.calls)
	}
}
