// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"fmt"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/types"
)

type externalProfile struct {
	etype.EType
	randomToKeyCalls int
}

func (*externalProfile) GetETypeID() int32   { return -1111 }
func (*externalProfile) GetKeyByteSize() int { return 11 }
func (p *externalProfile) RandomToKey(seed []byte) []byte {
	p.randomToKeyCalls++
	return seed
}

func main() {
	for _, id := range []int32{16, 17, 18, 19, 20, 23} {
		profile, err := crypto.GetEtype(id)
		if err != nil {
			panic(err)
		}
		key := generate(profile)
		fmt.Printf("%d %d\n", key.KeyType, len(key.KeyValue))
	}

	profile := &externalProfile{}
	key := generate(profile)
	fmt.Printf("%d %d %d\n", key.KeyType, len(key.KeyValue), profile.randomToKeyCalls)
}

func generate(profile etype.EType) types.EncryptionKey {
	key, err := types.GenerateEncryptionKey(profile)
	if err != nil {
		panic(err)
	}
	return key
}
