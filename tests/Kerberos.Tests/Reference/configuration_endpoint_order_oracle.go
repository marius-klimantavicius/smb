// Command configuration_endpoint_order_oracle checks stored endpoint order in the pinned gokrb5 module.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/jcmturner/gokrb5/v8/config"
)

const lookups = 64

type realmLists struct {
	KDC, KPasswdServer []string
}

func main() {
	c, err := config.Load(os.Args[1])
	if err != nil {
		panic(err)
	}
	check(c, "default realm KDCs", "", 1, false)
	check(c, "repeated realm password servers", "REPEAT.TEST", 0, true)
	check(c, "parsed admin-derived password servers", "ADMIN.TEST", 2, true)
	check(c, "single KDC", "SINGLE.TEST", 3, false)
	check(c, "single password server", "SINGLE.TEST", 3, true)
	for _, realm := range []string{"OLD.TEST", "INCOMPLETE.TEST"} {
		checkMissing(c.GetKDCs, realm, "no KDCs defined in configuration for realm "+realm)
		checkMissing(c.GetKpasswdServers, realm, "no kpasswd or kadmin defined in configuration for realm "+realm)
	}
}

func checkMissing(lookup func(string, bool) (int, map[int]string, error), realm, message string) {
	count, result, err := lookup(realm, true)
	if count != 0 || len(result) != 0 || err == nil || err.Error() != message {
		panic(fmt.Sprintf("%s: count %d, result %v, error %v", realm, count, result, err))
	}
	fmt.Println(message)
}

func check(c *config.Config, name, realm string, selected int, password bool) {
	lookup := c.GetKDCs
	if password {
		lookup = c.GetKpasswdServers
	}
	original := make([][]string, len(c.Realms))
	for i, r := range c.Realms {
		original[i] = slices.Clone(hosts(realmLists{r.KDC, r.KPasswdServer}, password))
	}
	want := slices.Clone(original[selected])
	slices.Sort(want)
	for attempt := 1; attempt <= lookups; attempt++ {
		count, result, err := lookup(realm, true)
		if err != nil || count == 0 || count != len(want) || count != len(result) {
			panic(fmt.Sprintf("%s lookup %d: count %d, result %v, error %v", name, attempt, count, result, err))
		}
		reverse := make([]string, count)
		for i := range reverse {
			reverse[i] = result[count-i]
		}
		sorted := slices.Clone(reverse)
		slices.Sort(sorted)
		if !slices.Equal(sorted, want) {
			panic(fmt.Sprintf("%s lookup %d: endpoint multiset changed", name, attempt))
		}
		for i, r := range jsonRealms(c) {
			expected := original[i]
			if i == selected {
				expected = reverse
			}
			raw := c.Realms[i]
			if !slices.Equal(hosts(r, password), expected) ||
				!slices.Equal(hosts(realmLists{raw.KDC, raw.KPasswdServer}, password), expected) {
				panic(fmt.Sprintf("%s lookup %d: unexpected stored or JSON order for realm index %d", name, attempt, i))
			}
		}
	}
	fmt.Printf("%s: %d lookups matched the stored and JSON reverse order\n", name, lookups)
}

func jsonRealms(c *config.Config) []realmLists {
	text, err := c.JSON()
	if err != nil {
		panic(err)
	}
	var decoded struct{ Realms []realmLists }
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		panic(err)
	}
	return decoded.Realms
}

func hosts(r realmLists, password bool) []string {
	if password {
		return r.KPasswdServer
	}
	return r.KDC
}
