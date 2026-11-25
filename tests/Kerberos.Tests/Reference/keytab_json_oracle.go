// Command keytab_json_oracle writes redacted keytab JSON from pinned gokrb5.
package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"
)

func main() {
	reference := os.Args[1]
	kt := keytab.New()
	writeJSON(reference, "empty", kt)

	const password = "synthetic-keytab-password"
	must(kt.AddEntry("svc/É<&>😀", "RÉALM<&>", password,
		time.Date(2026, 11, 25, 9, 8, 7, 123456700, time.FixedZone("east", (5*60+45)*60)), 7, 17))
	must(kt.AddEntry("fixture/\"node\\u003c\n\u2028\u2029", "TEST\tREALM\\\"", password,
		time.Date(2026, 11, 26, 18, 17, 16, 120000000, time.FixedZone("west", -210*60)), 255, 18))
	must(kt.AddEntry("alice", "SMB.TEST", password,
		time.Date(2026, 11, 25, 9, 8, 7, 0, time.UTC), 0, 17))
	writeJSON(reference, "populated", kt)

	encoded, err := os.ReadFile(filepath.Join(reference, "service-keytab.hex"))
	must(err)
	data, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	must(err)
	kt = keytab.New()
	must(kt.Unmarshal(data))
	writeJSON(reference, "service", kt)
}

func writeJSON(reference, name string, kt *keytab.Keytab) {
	metadata, err := kt.JSON()
	must(err)
	must(os.WriteFile(filepath.Join(reference, "keytab-json-"+name+".json"), []byte(metadata), 0644))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
