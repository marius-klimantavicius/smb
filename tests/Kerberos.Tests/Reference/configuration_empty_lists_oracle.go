// Command configuration_empty_lists_oracle distinguishes absent and empty lists on public configurations.
package main

import (
	"encoding/json"
	"fmt"
	"net"

	"github.com/jcmturner/gokrb5/v8/config"
)

func main() {
	for mask := 0; mask < 32; mask++ {
		cfg := config.New()
		realm := config.Realm{Realm: "X"}
		if mask&1 != 0 {
			cfg.LibDefaults.ExtraAddresses = []net.IP{}
		}
		if mask&2 != 0 {
			realm.AdminServer = []string{}
		}
		if mask&4 != 0 {
			realm.KDC = []string{}
		}
		if mask&8 != 0 {
			realm.KPasswdServer = []string{}
		}
		if mask&16 != 0 {
			realm.MasterKDC = []string{}
		}
		cfg.Realms = []config.Realm{realm}
		encoded, err := cfg.JSON()
		if err != nil {
			panic(err)
		}
		var fields struct {
			LibDefaults struct{ ExtraAddresses json.RawMessage }
			Realms      []map[string]json.RawMessage
		}
		if err := json.Unmarshal([]byte(encoded), &fields); err != nil {
			panic(err)
		}
		entry := fields.Realms[0]
		fmt.Printf("%d %s %s %s %s %s\n", mask, fields.LibDefaults.ExtraAddresses,
			entry["AdminServer"], entry["KDC"], entry["KPasswdServer"], entry["MasterKDC"])
	}
}
