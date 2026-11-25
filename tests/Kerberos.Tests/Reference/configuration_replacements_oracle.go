// Command configuration_replacements_oracle checks edits on a configuration shared with an existing client.
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
)

const (
	host    = "host.example.test."
	current = "CURRENT.TEST"
	backup  = "BACKUP.TEST"
)

func main() {
	cfg, err := config.Load(os.Args[1])
	must(err == nil, fmt.Sprint(err))
	cl := client.NewWithPassword("fixture-user", "", "fixture-password", cfg)
	check(cl, "initial", "HOST.TEST", "kdc.current.test:88", "admin.current.test:464")

	original := cfg.Realms[0]
	duplicate := config.Realm{Realm: current, KDC: []string{"duplicate.test:1088"}, KPasswdServer: []string{"duplicate.test:1464"}}
	second := config.Realm{Realm: backup, KDC: []string{"backup.test:2088"}, KPasswdServer: []string{"backup.test:2464"}}
	cfg.Realms = []config.Realm{original, duplicate, second}
	delete(cfg.DomainRealm, "host.example.test")
	cfg.DomainRealm["HOST.example.test"] = backup
	check(cl, "insert", current, "duplicate.test:1088", "admin.current.test:464")
	must(cfg.ResolveRealm("HOST.example.test.") == backup, "the replacement key is case sensitive")

	cfg.Realms = []config.Realm{duplicate, second, original}
	check(cl, "reorder", current, "kdc.current.test:88", "duplicate.test:1464")

	cfg.Realms = []config.Realm{second}
	defaults := cfg.LibDefaults
	defaults.DefaultRealm = backup
	defaults.Forwardable = true
	cfg.LibDefaults = defaults
	check(cl, "remove and switch default", current, "backup.test:2088", "backup.test:2464")
	count, _, err := cfg.GetKDCs(current, true)
	must(count == 0 && err != nil, "removed realm still has a KDC")

	cfg.Realms = nil
	cfg.DomainRealm = make(config.DomainRealm)
	check(cl, "nil realms, empty map", "", "", "")
	cfg.Realms = []config.Realm{}
	check(cl, "empty realms, empty map", "", "", "")
	cfg.DomainRealm = nil
	check(cl, "empty realms, nil map", "", "", "")
	cfg.Realms = nil
	check(cl, "nil realms, nil map", "", "", "")
}

func check(cl *client.Client, stage, realm, kdc, passwordServer string) {
	cfg := cl.Config
	must(cfg.ResolveRealm(host) == realm, stage+" domain resolution")
	for _, tcp := range []bool{false, true} {
		count, hosts, err := cfg.GetKDCs("", tcp)
		must(matches(count, hosts, err, kdc), stage+" KDC lookup")
		count, hosts, err = cfg.GetKpasswdServers(cfg.LibDefaults.DefaultRealm, tcp)
		must(matches(count, hosts, err, passwordServer), stage+" password server lookup")
	}
	configJSON, err := cfg.JSON()
	must(err == nil, stage+" configuration JSON")
	var output bytes.Buffer
	clientError := cl.Diagnostics(&output)
	report := output.String()
	must(strings.Contains(report, "Krb5 config:\n"+configJSON+"\n"), stage+" client configuration")
	if kdc == "" {
		reason := "no KDCs defined in configuration for realm " + cfg.LibDefaults.DefaultRealm
		expected := fmt.Sprintf("error when resolving KDCs for UDP communication: %s\nno KDCs resolved for communication via UDP.\nerror when resolving KDCs for TCP communication: %s\nno KDCs resolved for communication via TCP.", reason, reason)
		must(clientError != nil && clientError.Error() == expected && !strings.Contains(report, "UDP KDCs:"), stage+" missing KDC diagnostics")
	} else {
		hosts := fmt.Sprintf("{\n  \"1\": %q\n}", kdc)
		must(clientError == nil && strings.HasSuffix(report, "UDP KDCs: "+hosts+"\nTCP KDCs: "+hosts+"\n"), stage+" client KDCs")
	}
	fmt.Printf("%s\t%s\t%s\t%s\t%x\n", stage, realm, kdc, passwordServer, sha256.Sum256([]byte(configJSON)))
}

func matches(count int, hosts map[int]string, err error, expected string) bool {
	if expected == "" {
		return count == 0 && len(hosts) == 0 && err != nil
	}
	return count == 1 && len(hosts) == 1 && hosts[1] == expected && err == nil
}

func must(ok bool, message string) {
	if !ok {
		panic(message)
	}
}
