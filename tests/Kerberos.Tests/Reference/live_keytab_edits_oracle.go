// Run against the pinned gokrb5 module with verify-live-keytab-edits.sh.
package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/types"
)

const (
	username    = "app-user"
	serviceName = "HTTP/host.keytab.test"
	otherName   = "unused"
	extraName   = "HTTP/backup.keytab.test"
	enctype     = etypeID.AES256_CTS_HMAC_SHA1_96
)

func main() {
	check(len(os.Args) == 4, "expected a config and two fixture keytabs")
	cfg, err := config.Load(os.Args[1])
	check(err == nil, "load fixture config")
	realm := cfg.LibDefaults.DefaultRealm
	kt, err := keytab.Load(os.Args[2])
	check(err == nil, "load issued keytab")
	extra, err := keytab.Load(os.Args[3])
	check(err == nil && len(extra.Entries) == 1, "load extra entry")

	printEntries("issued", kt, realm, username, serviceName, otherName)
	kt.Entries = append(kt.Entries, extra.Entries[0])
	printEntries("added", kt, realm, username, serviceName, otherName, extraName)
	copy(kt.Entries[1:], kt.Entries)
	kt.Entries[0] = extra.Entries[0]
	printEntries("reordered", kt, realm, extraName, username, serviceName, otherName)
	kt.Entries = slices.Delete(kt.Entries, 3, 4)
	printEntries("pruned", kt, realm, extraName, username, serviceName)
	data, err := kt.Marshal()
	check(err == nil, "encode edited keytab")
	reloaded := keytab.New()
	check(reloaded.Unmarshal(data) == nil, "decode edited keytab")
	printEntries("reloaded", reloaded, realm, extraName, username, serviceName)

	for _, principal := range []string{username, serviceName} {
		key, version, err := kt.GetEncryptionKey(name(principal), realm, 1, enctype)
		check(err == nil && key.KeyType == enctype && version == 1, "select principal and KVNO")
		fmt.Printf("selected\t%s@%s\t%d\t%d\n", principal, realm, version, key.KeyType)
	}
	verifier := service.NewSettings(kt)
	req := loginAndRequest(kt, cfg)
	ok, creds, err := service.VerifyAPREQ(&req, verifier)
	check(err == nil && ok && creds.Authenticated() && creds.UserName() == username &&
		creds.Realm() == realm, "verify service ticket and authenticated client")
	fmt.Printf("accepted\t%s@%s\t%s@%s\n", creds.UserName(), creds.Realm(), req.Ticket.SName.PrincipalNameString(), req.Ticket.Realm)

	kt.Entries = slices.Delete(kt.Entries, 2, 3)
	printEntries("service-removed", kt, realm, extraName, username)
	_, _, err = kt.GetEncryptionKey(name(serviceName), realm, 1, enctype)
	missing := fmt.Sprintf("matching key not found in keytab. Looking for %q realm: %s kvno: 1 etype: %d", serviceName, realm, enctype)
	check(err != nil && err.Error() == missing, "lookup rejects the removed entry")
	req = loginAndRequest(kt, cfg)
	ok, creds, err = service.VerifyAPREQ(&req, verifier)
	check(!ok && creds == nil && err != nil && strings.Contains(err.Error(), "KRB_AP_ERR_NOKEY") &&
		strings.Contains(err.Error(), missing), "service rejects the removed entry")
	fmt.Println("service-removed\tlookup=no-match\tverify=no-match")
}

func printEntries(phase string, kt *keytab.Keytab, realm string, names ...string) {
	check(len(kt.Entries) == len(names), phase+": entry count")
	for i, entry := range kt.Entries {
		p := entry.Principal
		check(p.String() == names[i]+"@"+realm && int(p.NumComponents) == len(name(names[i]).NameString) &&
			entry.KVNO8 == 1 && entry.KVNO == 1 && entry.Key.KeyType == enctype, phase+": entry metadata")
		fmt.Printf("%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\n", phase, p.String(), p.NumComponents, p.NameType,
			entry.KVNO8, entry.KVNO, entry.Key.KeyType, entry.Timestamp.Unix())
	}
}

func loginAndRequest(kt *keytab.Keytab, cfg *config.Config) messages.APReq {
	realm := cfg.LibDefaults.DefaultRealm
	cl := client.NewWithKeytab(username, realm, kt, cfg, client.DisablePAFXFAST(true))
	defer cl.Destroy()
	check(cl.Login() == nil, "log in with the edited keytab")
	fmt.Printf("login\t%s@%s\n", cl.Credentials.UserName(), cl.Credentials.Realm())
	ticket, key, err := cl.GetServiceTicket(serviceName)
	check(err == nil && ticket.SName.PrincipalNameString() == serviceName && ticket.Realm == realm &&
		ticket.EncPart.EType == enctype && ticket.EncPart.KVNO == 1, "obtain the issued service ticket")
	fmt.Printf("ticket\t%s@%s\t%d\t%d\n", ticket.SName.PrincipalNameString(), ticket.Realm,
		ticket.EncPart.KVNO, ticket.EncPart.EType)
	auth, err := types.NewAuthenticator(realm, cl.Credentials.CName())
	check(err == nil, "create an authenticator")
	req, err := messages.NewAPReq(ticket, key, auth)
	check(err == nil, "create a service request")
	return req
}

func name(principal string) types.PrincipalName {
	return types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, principal)
}

func check(ok bool, stage string) {
	if !ok {
		fmt.Fprintln(os.Stderr, stage)
		os.Exit(1)
	}
}
