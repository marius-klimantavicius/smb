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
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

var (
	unsupportedAS  = errors.New("AS rejected with KDC_ERR_ETYPE_NOSUPP (14)")
	unsupportedTGS = errors.New("cross-domain TGS rejected with KDC_ERR_ETYPE_NOSUPP (14)")
)

const (
	user     = "testuser1"
	home     = "HOME.TRUST.TEST"
	resource = "RESOURCE.TRUST.TEST"
	service  = "HTTP/host.resource.trust.test"
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, unsupportedAS) {
			fmt.Println("gokrb5", err)
			os.Exit(15)
		}
		if errors.Is(err, unsupportedTGS) {
			fmt.Println("gokrb5", err)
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
	clientKeytab := os.Getenv("AD_TRUST_CLIENT_KEYTAB")
	if clientKeytab == "" {
		clientKeytab = "/tmp/client.keytab"
	}
	kt, err := keytab.Load(clientKeytab)
	if err != nil {
		return err
	}
	cl := client.NewWithKeytab(user, home, kt, cfg, client.DisablePAFXFAST(true),
		client.Logger(log.New(os.Stdout, "gokrb5: ", 0)))
	defer cl.Destroy()
	if err := cl.Login(); err != nil {
		if isUnsupportedEnctype(err) {
			fmt.Printf("gokrb5 AS %v\n", err)
			return unsupportedAS
		}
		return fmt.Errorf("keytab login: %w", err)
	}
	fmt.Println("gokrb5 keytab login PASS")

	ticket, key, err := cl.GetServiceTicket(service)
	if err != nil {
		if isUnsupportedEnctype(err) {
			fmt.Printf("gokrb5 TGS %v\n", err)
			return unsupportedTGS
		}
		return fmt.Errorf("cross-domain TGS: %w", err)
	}
	fmt.Printf("gokrb5 ticket %s@%s session enctype %d ticket enctype %d\n",
		ticket.SName.PrincipalNameString(), ticket.Realm, key.KeyType, ticket.EncPart.EType)
	if ticket.SName.PrincipalNameString() != service || ticket.Realm != resource {
		return fmt.Errorf("unexpected service principal or realm")
	}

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
	fmt.Printf("gokrb5 HTTP 204 and verified PAC PASS %s@%s\n", user, home)
	if serviceKeytab := os.Getenv("AD_TRUST_SERVICE_KEYTAB"); serviceKeytab != "" {
		if err := checkGoPAC(ticket, serviceKeytab); err != nil {
			return err
		}
	}
	if int(key.KeyType) != expected {
		return fmt.Errorf("expected session enctype %d, got %d", expected, key.KeyType)
	}
	return nil
}

func isUnsupportedEnctype(err error) bool {
	// The pinned client can wrap the KDC rejection in a contextual string.
	return strings.Contains(err.Error(), "KRB Error: (14) KDC_ERR_ETYPE_NOSUPP")
}

func checkGoPAC(ticket messages.Ticket, serviceKeytab string) error {
	kt, err := keytab.Load(serviceKeytab)
	if err != nil {
		return err
	}
	if err := ticket.DecryptEncPart(kt, nil); err != nil {
		return fmt.Errorf("gokrb5 service ticket decryption: %w", err)
	}
	found, pac, err := ticket.GetPACType(kt, nil, log.New(os.Stdout, "gokrb5 PAC: ", 0))
	if err != nil {
		return fmt.Errorf("gokrb5 PAC verification: %w", err)
	}
	if !found || pac.KerbValidationInfo == nil ||
		pac.KerbValidationInfo.EffectiveName.Value != user || pac.KerbValidationInfo.LogonDomainName.Value != "HOME" {
		return fmt.Errorf("gokrb5 PAC did not identify the expected home user")
	}
	fmt.Printf("gokrb5 upstream ticket decryption and PAC PASS effective name %s logon domain HOME\n", user)
	return nil
}
