package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const realm = "TEST.GOKRB5"
const service = "HTTP/host.test.gokrb5"

type cacheMetadata struct {
	SPN                                     string
	AuthTime, StartTime, EndTime, RenewTill time.Time
}

func main() {
	if len(os.Args) != 2 {
		panic("expected the pinned MIT fixture endpoint")
	}
	cfg, err := config.NewFromString(fmt.Sprintf(`
[libdefaults]
    default_realm = TEST.GOKRB5
    dns_lookup_kdc = false
    noaddresses = true
    udp_preference_limit = 1
    ticket_lifetime = 1h
    renew_lifetime = 1m
[realms]
    TEST.GOKRB5 = {
        kdc = %s
    }
`, os.Args[1]))
	check(err)
	cl := client.NewWithPassword("testuser1", realm, "passwordvalue", cfg)
	defer cl.Destroy()
	if _, _, ok := cl.GetCachedTicket(service); ok {
		panic("unexpected cache hit before login")
	}
	check(cl.Login())
	cl.Config.LibDefaults.TicketLifetime = 6 * time.Second
	original, originalKey, err := cl.GetServiceTicket(service)
	check(err)
	entry := cacheEntry(cl)
	if !entry.RenewTill.After(entry.EndTime) {
		panic("the test KDC did not issue a renewable service ticket")
	}
	cached, cachedKey, ok := cl.GetCachedTicket(service)
	if !ok || !bytes.Equal(cached.EncPart.Cipher, original.EncPart.Cipher) ||
		!bytes.Equal(cachedKey.KeyValue, originalKey.KeyValue) {
		panic("the valid service ticket was not reused")
	}

	time.Sleep(time.Until(entry.EndTime))
	_, _, err = cl.TGSREQGenerateAndExchange(original.SName, realm, original, originalKey, true)
	if err == nil || !strings.Contains(err.Error(), "KRB_AP_ERR_BAD_INTEGRITY") {
		panic(fmt.Sprintf("expected KDC error 31 from explicit service ticket renewal, got %v", err))
	}
	cached, cachedKey, ok = cl.GetCachedTicket(service)
	if ok || !bytes.Equal(cached.EncPart.Cipher, original.EncPart.Cipher) ||
		!bytes.Equal(cachedKey.KeyValue, originalKey.KeyValue) || cacheEntry(cl) != entry {
		panic("the rejected renewal did not retain the original ticket and metadata with a false result")
	}
	fresh, freshKey, err := cl.GetServiceTicket(service)
	check(err)
	replacement := cacheEntry(cl)
	cached, cachedKey, ok = cl.GetCachedTicket(service)
	if !replacement.EndTime.After(entry.EndTime) ||
		bytes.Equal(original.EncPart.Cipher, fresh.EncPart.Cipher) || !ok ||
		!bytes.Equal(cached.EncPart.Cipher, fresh.EncPart.Cipher) ||
		!bytes.Equal(cachedKey.KeyValue, freshKey.KeyValue) {
		panic("service acquisition did not replace the expired ticket and reuse the replacement")
	}
	fmt.Println("Pinned gokrb5 cached service-ticket renewal received KDC error 31, retained the expired entry, and reacquired the service ticket.")

	verifyTgsKeyUsage(cl, original, originalKey, entry.EndTime)
}

func verifyTgsKeyUsage(cl *client.Client, original messages.Ticket, key types.EncryptionKey, originalEnd time.Time) {
	req, err := messages.NewTGSReq(cl.Credentials.CName(), realm, cl.Config, original, key, original.SName, true)
	check(err)
	var ap messages.APReq
	check(ap.Unmarshal(req.PAData[0].PADataValue))
	// Change only the authenticator key usage to the one MIT uses for PA-TGS-REQ.
	auth, err := crypto.DecryptEncPart(ap.EncryptedAuthenticator, key, keyusage.AP_REQ_AUTHENTICATOR)
	check(err)
	ap.EncryptedAuthenticator, err = crypto.GetEncryptedData(auth, key,
		keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR, ap.EncryptedAuthenticator.KVNO)
	check(err)
	req.PAData[0].PADataValue, err = ap.Marshal()
	check(err)
	_, renewed, err := cl.TGSExchange(req, realm, original, key, 0)
	check(err)
	end := renewed.DecryptedEncPart.EndTime
	ticket, cachedKey, ok := cl.GetCachedTicket(service)
	if !end.After(originalEnd) || !cacheEntry(cl).EndTime.Equal(end) || !ok ||
		!bytes.Equal(ticket.EncPart.Cipher, renewed.Ticket.EncPart.Cipher) ||
		!bytes.Equal(cachedKey.KeyValue, renewed.DecryptedEncPart.Key.KeyValue) {
		panic("the explicit TGS key usage control did not renew the service ticket in cache")
	}
	fmt.Println("Go control with authenticator key usage 7 renewed the service ticket and cached the TGS reply.")
}

func cacheEntry(cl *client.Client) cacheMetadata {
	var diagnostics bytes.Buffer
	cl.Print(&diagnostics)
	_, cache, found := strings.Cut(diagnostics.String(), "Service ticket cache:\n")
	if !found {
		panic("service cache missing from client diagnostics")
	}
	var entries []cacheMetadata
	check(json.NewDecoder(strings.NewReader(cache)).Decode(&entries))
	if len(entries) != 1 || entries[0].SPN != service {
		panic("expected one cache entry for the requested service")
	}
	return entries[0]
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
