// Command client obtains a ticket and presents it to the disposable AD trust fixture.
package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

var unsupportedEnctype = errors.New("cross-domain TGS rejected with KDC_ERR_ETYPE_NOSUPP (14)")

const (
	user     = "testuser1"
	home     = "HOME.TRUST.TEST"
	resource = "RESOURCE.TRUST.TEST"
	service  = "HTTP/host.resource.trust.test"
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, unsupportedEnctype) {
			fmt.Println("gokrb5 cross-domain TGS REJECTED KDC_ERR_ETYPE_NOSUPP (14)")
			os.Exit(14)
		}
		fmt.Fprintln(os.Stderr, "gokrb5 FAIL:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("expected Kerberos configuration, session enctype and HTTP URL")
	}
	cfg, err := config.Load(os.Args[1])
	if err != nil {
		return err
	}
	expected, err := strconv.Atoi(os.Args[2])
	if err != nil {
		return err
	}
	kt, err := keytab.Load("/tmp/client.keytab")
	if err != nil {
		return err
	}
	cl := client.NewWithKeytab(user, home, kt, cfg, client.DisablePAFXFAST(true),
		client.Logger(log.New(os.Stdout, "gokrb5: ", 0)))
	defer cl.Destroy()
	if err := cl.Login(); err != nil {
		return fmt.Errorf("keytab login: %w", err)
	}
	fmt.Println("gokrb5 keytab login PASS")

	ticket, key, err := cl.GetServiceTicket(service)
	if err != nil {
		// The pinned Go client returns a contextual string for this KDC rejection.
		if expected == 23 && strings.Contains(err.Error(), "KRB Error: (14) KDC_ERR_ETYPE_NOSUPP") {
			fmt.Printf("gokrb5 TGS %v\n", err)
			return unsupportedEnctype
		}
		return fmt.Errorf("cross-domain TGS: %w", err)
	}
	if ticket.SName.PrincipalNameString() != service || ticket.Realm != resource || int(key.KeyType) != expected {
		return fmt.Errorf("unexpected ticket %s@%s, session enctype %d", ticket.SName.PrincipalNameString(), ticket.Realm, key.KeyType)
	}
	fmt.Printf("gokrb5 ticket PASS %s@%s session enctype %d\n", service, resource, key.KeyType)

	req, err := http.NewRequest(http.MethodGet, os.Args[3], nil)
	if err != nil {
		return err
	}
	if err := spnego.SetSPNEGOHeader(cl, req, service); err != nil {
		return fmt.Errorf("HTTP Negotiate header: %w", err)
	}
	hc := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("HTTP service returned %s", resp.Status)
	}
	fmt.Printf("gokrb5 HTTP and verified PAC PASS %s@%s\n", user, home)
	return nil
}
