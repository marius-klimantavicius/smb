// Command credential_json_oracle writes redacted credential JSON from pinned gokrb5.
package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

func main() {
	reference := os.Args[1]
	cacheFixture, err := os.ReadFile(filepath.Join(reference, "ccache-identity.txt"))
	must(err)
	cacheHex, _, _ := strings.Cut(string(cacheFixture), "\n")
	cacheBytes, err := hex.DecodeString(strings.TrimSpace(cacheHex))
	must(err)
	var cache credentials.CCache
	must(cache.Unmarshal(cacheBytes))
	identity := cache.GetClientCredentials()
	writeJSON(reference, "empty", identity)

	identity.SetDisplayName("É<&>😀")
	identity.SetAuthTime(time.Date(2026, 11, 25, 9, 8, 7, 123456700, time.FixedZone("east", 90*60)))
	writeJSON(reference, "unicode", identity)

	identity = new(credentials.Credentials)
	must(identity.Unmarshal(readHex(reference, "credentials-gob.hex")))
	identity.SetUserName("fixture/\"agent\\u003c")
	identity.SetDisplayName("\b\t\n\f\r\x00\x1b\x1f\x7f\u0085\u00a0\u2028\u2029\ufffd")
	identity.SetRealm("〈RÉALM&〉")
	identity.SetValidUntil(time.Date(2026, 11, 26, 18, 17, 16, 120000000, time.FixedZone("west", -210*60)))
	identity.SetAuthTime(time.Date(2026, 11, 25, 9, 8, 7, 100, time.UTC))
	identity.SetAuthenticated(true)
	identity.SetHuman(true)
	identity.SetAttribute("private-attribute", "fixture-attribute-value")
	identity.AddAuthzAttribute("private-authorization")
	identity.WithPassword("fixture-password")
	writeJSON(reference, "password", identity)

	kt := keytab.New()
	must(kt.Unmarshal(readHex(reference, "service-keytab.hex")))
	identity.WithKeytab(kt)
	writeJSON(reference, "keytab", identity)
}

func readHex(reference, name string) []byte {
	text, err := os.ReadFile(filepath.Join(reference, name))
	must(err)
	data, err := hex.DecodeString(strings.TrimSpace(string(text)))
	must(err)
	return data
}

func writeJSON(reference, name string, identity *credentials.Credentials) {
	metadata, err := identity.JSON()
	must(err)
	must(os.WriteFile(filepath.Join(reference, "credential-json-"+name+".json"), []byte(metadata), 0644))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
