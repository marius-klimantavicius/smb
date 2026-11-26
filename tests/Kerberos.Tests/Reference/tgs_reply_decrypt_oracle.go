package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	if len(os.Args) != 2 {
		panic("expected the disposable MIT fixture's TGT cache")
	}
	cache, err := credentials.LoadCCache(os.Args[1])
	check(err)
	tgt, found := cache.GetEntry(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+cache.GetClientRealm()))
	if !found {
		panic("expected a TGT in the fixture cache")
	}
	defer clear(tgt.Key.KeyValue)

	wire, err := io.ReadAll(os.Stdin)
	check(err)
	var reply messages.TGSRep
	check(reply.Unmarshal(wire))
	check(reply.DecryptEncPart(tgt.Key))
	defer clear(reply.DecryptedEncPart.Key.KeyValue)
	encoded, err := reply.DecryptedEncPart.Marshal()
	check(err)
	defer clear(encoded)

	wrongKey := tgt.Key
	wrongKey.KeyValue = append([]byte(nil), tgt.Key.KeyValue...)
	defer clear(wrongKey.KeyValue)
	wrongKey.KeyValue[0] ^= 1
	if reply.DecryptEncPart(wrongKey) == nil {
		panic("accepted a wrong session key")
	}

	fmt.Printf("%x\n", sha256.Sum256(encoded))
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
