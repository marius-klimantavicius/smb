// Command client_logging_oracle records ordinary client log lines from pinned gokrb5.
package main

import (
	"log"
	"os"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

func main() {
	realm := os.Getenv("KERBEROS_TEST_REALM")
	service := os.Getenv("KERBEROS_TEST_SERVICE")
	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = realm
	cfg.LibDefaults.NoAddresses = true
	cfg.LibDefaults.UDPPreferenceLimit = 1
	cfg.Realms = []config.Realm{{Realm: realm, KDC: []string{os.Getenv("KERBEROS_TEST_KDC")}}}
	cl := client.NewWithPassword(os.Getenv("KERBEROS_TEST_USERNAME"), realm,
		os.Getenv("KERBEROS_TEST_PASSWORD"), cfg, client.Logger(log.New(os.Stdout, "", 0)))
	if err := cl.Login(); err != nil {
		log.Fatal(err)
	}
	if err := cl.AffirmLogin(); err != nil {
		log.Fatal(err)
	}
	if _, _, ok := cl.GetCachedTicket(service); ok {
		log.Fatal("unexpected cache entry before service ticket exchange")
	}
	token, err := spnego.SPNEGOClient(cl, service).InitSecContext()
	if err != nil {
		log.Fatal(err)
	}
	kt, err := keytab.Load(os.Getenv("KERBEROS_TEST_SERVICE_KEYTAB"))
	if err != nil {
		log.Fatal(err)
	}
	if ok, _, status := spnego.SPNEGOService(kt).AcceptSecContext(token); !ok {
		log.Fatal(status.Message)
	}
	if _, _, err := cl.GetServiceTicket(service); err != nil {
		log.Fatal(err)
	}
	cl.Destroy()
}
