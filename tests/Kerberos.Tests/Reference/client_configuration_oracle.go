// Command client_configuration_oracle records IsConfigured results from pinned gokrb5.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

const realm = "TEST.GOKRB5"

func main() {
	c := config.New()
	c.LibDefaults.DefaultRealm = realm
	c.LibDefaults.DNSLookupKDC = false
	empty := config.Realm{Realm: realm}
	populated := config.Realm{Realm: realm, KDC: []string{"kdc.fixture:88"}}
	c.Realms = []config.Realm{populated}

	emit("password", client.NewWithPassword("fixture", realm, "password", c))
	emit("empty-username", client.NewWithPassword("", "", "", c))
	emit("empty-realm", client.NewWithPassword("fixture", "", "", c))
	emit("empty-password", client.NewWithPassword("fixture", realm, "", c))
	cl := client.NewWithPassword("fixture", realm, "password", c)
	cl.Credentials.SetUserName("")
	emit("empty-credential-username", cl)

	kt := keytab.New()
	emit("empty-keytab", client.NewWithKeytab("fixture", realm, kt, c))
	must(kt.AddEntry("fixture", realm, "password", time.Unix(0, 0), 1, etypeID.AES128_CTS_HMAC_SHA1_96))
	emit("keytab", client.NewWithKeytab("fixture", realm, kt, c))

	c.Realms = []config.Realm{empty, populated}
	emit("first-realm-empty", client.NewWithPassword("fixture", realm, "password", c))
	emit("unlisted-realm", client.NewWithPassword("fixture", strings.ToLower(realm), "password", c))
	c.LibDefaults.DNSLookupKDC = true
	emit("dns-kdc", client.NewWithPassword("fixture", realm, "password", c))
	c.LibDefaults.DNSLookupKDC = false
	c.Realms = []config.Realm{populated, empty}
	emit("first-realm-populated", client.NewWithPassword("fixture", realm, "password", c))

	text, err := os.ReadFile(os.Args[1])
	must(err)
	data, err := hex.DecodeString(strings.TrimSpace(string(text)))
	must(err)
	var cache credentials.CCache
	must(cache.Unmarshal(data))
	cl, err = client.NewFromCCache(&cache, c)
	must(err)
	emit("cached-session", cl)
	for _, entry := range cache.Credentials {
		entry.AuthTime = time.Time{}
	}
	cl, err = client.NewFromCCache(&cache, c)
	must(err)
	if ok, err := cl.IsConfigured(); ok || err == nil || err.Error() != "client has neither a keytab nor a password set and no session" {
		panic(fmt.Sprintf("unexpected zero AuthTime result: %v, %v", ok, err))
	}
}

func emit(name string, cl *client.Client) {
	ok, err := cl.IsConfigured()
	if ok && err == nil {
		fmt.Println(name)
		return
	}
	if ok || err == nil {
		panic(fmt.Sprintf("%s: inconsistent configuration result: %v, %v", name, ok, err))
	}
	if loginErr := cl.Login(); loginErr == nil || loginErr.Error() != err.Error() {
		panic(fmt.Sprintf("%s: unexpected login preflight result: %v", name, loginErr))
	}
	fmt.Printf("%s\t%s\n", name, err)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
