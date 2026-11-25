// Command configuration_enctypes_oracle records gokrb5 configuration and request enctype behavior.
package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const parsed = `[libdefaults]
default_tkt_enctypes = unknown aes128-cts aes256-sha2 aes128-cts AES128-CTS rc4-hmac-exp
default_tgs_enctypes = aes256-cts des3-cbc-sha1-kd camellia128-cts-cmac aes128-sha2
permitted_enctypes = rc4-hmac aes128-cts des-cbc-crc aes128-cts
allow_weak_crypto = true
`

func main() {
	emit("default", config.New())
	emit("parsed", parse(parsed))
	emit("parsed-no-ids", parse(`[libdefaults]
default_tkt_enctypes = unknown
default_tgs_enctypes =
permitted_enctypes = des-cbc-crc camellia128-cts-cmac
`))

	c := config.New()
	c.LibDefaults.DefaultTktEnctypes = []string{"aes128-cts"}
	c.LibDefaults.DefaultTGSEnctypeIDs = []int32{17, 18}
	c.LibDefaults.PermittedEnctypeIDs = []int32{}
	emit("edited-default", c)

	c = parse(parsed)
	c.LibDefaults.DefaultTktEnctypes = []string{}
	c.LibDefaults.DefaultTGSEnctypes = []string{"aes128-sha1"}
	c.LibDefaults.PermittedEnctypes = []string{"unknown"}
	emit("edited-parsed-names", c)

	c = parse(parsed)
	c.LibDefaults.DefaultTktEnctypeIDs = []int32{26, 17, -42, 17, 0}
	c.LibDefaults.DefaultTGSEnctypeIDs = []int32{}
	c.LibDefaults.PermittedEnctypeIDs = []int32{0, -2147483648, 2147483647, 23, 23}
	emit("edited-parsed-ids", c)

	c = config.New()
	c.LibDefaults.DefaultTktEnctypeIDs = []int32{}
	c.LibDefaults.DefaultTGSEnctypeIDs = []int32{25, -9, 18, 17, 18}
	c.LibDefaults.PermittedEnctypeIDs = nil
	emit("empty-initial", c)
}

func parse(input string) *config.Config {
	c, err := config.NewFromString(input)
	check(err)
	return c
}

func emit(name string, c *config.Config) {
	configuration, err := c.JSON()
	check(err)
	var decoded struct{ LibDefaults map[string]json.RawMessage }
	check(json.Unmarshal([]byte(configuration), &decoded))
	fields := make(map[string]json.RawMessage)
	for _, key := range []string{"DefaultTktEnctypes", "DefaultTktEnctypeIDs", "DefaultTGSEnctypes", "DefaultTGSEnctypeIDs", "PermittedEnctypes", "PermittedEnctypeIDs"} {
		fields[key] = decoded.LibDefaults[key]
	}
	configJSON, err := json.Marshal(fields)
	check(err)

	const realm = "AUDIT.TEST"
	client := types.NewPrincipalName(1, "alice")
	service := types.NewPrincipalName(3, "HTTP/host.audit.test")
	as, err := messages.NewASReq(realm, c, client, service)
	check(err)
	tgt := messages.Ticket{TktVNO: 5, Realm: realm, SName: types.NewPrincipalName(2, "krbtgt/"+realm),
		EncPart: types.EncryptedData{EType: 17, Cipher: []byte{0}}}
	tgs, err := messages.NewTGSReq(client, realm, c, tgt, types.EncryptionKey{KeyType: 17, KeyValue: make([]byte, 16)}, service, false)
	check(err)
	fmt.Printf("%s\t%s\t%x\t%x\n", name, configJSON, normalizedBody(&as.ReqBody), normalizedBody(&tgs.ReqBody))
}

func normalizedBody(body *messages.KDCReqBody) []byte {
	body.Till = time.Date(2025, 1, 3, 3, 4, 5, 0, time.UTC)
	body.Nonce = 42
	b, err := body.Marshal()
	check(err)
	return b
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
