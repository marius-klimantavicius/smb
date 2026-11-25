// Run from the pinned gokrb5 v8 module to generate kdc-renewal.txt.
package main

import (
	"bytes"
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	const home, target = "TEST.GOKRB5", "REFERRAL.TEST"
	cfg := config.New()
	cfg.LibDefaults.DefaultTGSEnctypeIDs = []int32{17}
	client := types.NewPrincipalName(1, "testuser1")
	service := types.NewPrincipalName(1, "HTTP/host.test.gokrb5")
	key := types.EncryptionKey{KeyType: 17, KeyValue: []byte("0123456789abcdef")}
	ticket := func(realm string) messages.Ticket {
		return messages.Ticket{TktVNO: 5, Realm: home, SName: types.NewPrincipalName(2, "krbtgt/"+realm),
			EncPart: types.EncryptedData{EType: 17, KVNO: 1, Cipher: []byte{1, 2, 3}}}
	}

	for _, renewal := range []bool{false, true} {
		req, err := messages.NewTGSReq(client, home, cfg, ticket(home), key, service, renewal)
		if err != nil {
			panic(err)
		}
		wire := marshal(req)
		copied := req
		copied.Renewal = !renewal
		var decoded messages.TGSReq
		if err := decoded.Unmarshal(wire); err != nil {
			panic(err)
		}
		if req.Renewal != renewal || decoded.Renewal || !bytes.Equal(wire, marshal(copied)) ||
			types.IsFlagSet(&decoded.ReqBody.KDCOptions, flags.Renew) != renewal {
			panic("unexpected TGS renewal metadata or wire flag")
		}
		fmt.Printf("home-%t %x\n", renewal, normalized(req))

		// The ordinary TGSExchange referral calls NewTGSReq with the copied metadata.
		referral, err := messages.NewTGSReq(client, target, cfg, ticket(target), key, copied.ReqBody.SName, copied.Renewal)
		if err != nil {
			panic(err)
		}
		if referral.Renewal != !renewal {
			panic("unexpected TGS referral metadata")
		}
		fmt.Printf("referral-%t %x\n", referral.Renewal, normalized(referral))
	}
}

func normalized(req messages.TGSReq) []byte {
	req.ReqBody.Till = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	req.ReqBody.Nonce = 42
	req.PAData = nil
	return marshal(req)
}

func marshal(req messages.TGSReq) []byte {
	der, err := req.Marshal()
	if err != nil {
		panic(err)
	}
	return der
}
