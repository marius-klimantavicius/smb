package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const realm = "TEST.GOKRB5"
const service = "HTTP/host.test.gokrb5"

func main() {
	if len(os.Args) != 2 {
		panic("expected the pinned MIT fixture endpoint")
	}
	cfg, err := config.NewFromString(fmt.Sprintf(`
[libdefaults]
    default_realm = TEST.GOKRB5
    dns_lookup_kdc = false
    forwardable = true
    noaddresses = true
    udp_preference_limit = 1
    default_tkt_enctypes = aes256-cts-hmac-sha1-96
    default_tgs_enctypes = aes256-cts-hmac-sha1-96
    ticket_lifetime = 1h
    renew_lifetime = 2h
[realms]
    TEST.GOKRB5 = {
        kdc = %s
    }
`, os.Args[1]))
	check(err)
	cl := client.NewWithPassword("testuser1", realm, "passwordvalue", cfg)
	defer cl.Destroy()

	req, as := authenticate(cl, 42, nil)
	defer clear(as.DecryptedEncPart.Key.KeyValue)
	principal := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, service)
	tgsReq, tgs, err := cl.TGSREQGenerateAndExchange(principal, realm, as.Ticket, as.DecryptedEncPart.Key, false)
	check(err)
	defer clear(tgs.DecryptedEncPart.Key.KeyValue)

	addressClient := client.NewWithPassword("testuser1", realm, "passwordvalue", cfg, client.DisablePAFXFAST(true))
	defer addressClient.Destroy()
	ipv4 := types.HostAddress{AddrType: 2, Address: []byte{192, 0, 2, 10}}
	ipv6 := types.HostAddress{AddrType: 24, Address: net.ParseIP("2001:db8::10").To16()}
	addressReq, addressed := authenticate(addressClient, 44, []types.HostAddress{ipv4, ipv6, ipv4})
	defer clear(addressed.DecryptedEncPart.Key.KeyValue)

	check(json.NewEncoder(os.Stdout).Encode(map[string]any{
		"as":        metadata(as.DecryptedEncPart, req.ReqBody.Nonce, as.DecryptedEncPart.AuthTime, req.ReqBody.Till, req.ReqBody.RTime),
		"tgs":       metadata(tgs.DecryptedEncPart, tgsReq.ReqBody.Nonce, as.DecryptedEncPart.AuthTime, as.DecryptedEncPart.EndTime, tgsReq.ReqBody.RTime),
		"addressed": metadata(addressed.DecryptedEncPart, addressReq.ReqBody.Nonce, addressed.DecryptedEncPart.AuthTime, addressReq.ReqBody.Till, addressReq.ReqBody.RTime),
	}))
}

func authenticate(cl *client.Client, nonce int, addresses []types.HostAddress) (messages.ASReq, messages.ASRep) {
	req, err := messages.NewASReqForTGT(realm, cl.Config, cl.Credentials.CName())
	check(err)
	req.ReqBody.Nonce = nonce
	req.ReqBody.Addresses = addresses
	rep, err := cl.ASExchange(realm, req, 0)
	check(err)
	if skew := time.Since(rep.DecryptedEncPart.AuthTime); skew < -time.Minute || skew > time.Minute {
		panic("AS authentication time is outside the live fixture window")
	}
	return req, rep
}

func metadata(part messages.EncKDCRepPart, nonce int, auth, end, renew time.Time) map[string]any {
	last := make([]map[string]any, 0, len(part.LastReqs))
	for _, item := range part.LastReqs {
		last = append(last, map[string]any{"type": item.LRType, "time": item.LRValue.Unix()})
	}
	addresses := make([]map[string]any, 0, len(part.CAddr))
	for _, address := range part.CAddr {
		addresses = append(addresses, map[string]any{"type": address.AddrType, "bytes": hex.EncodeToString(address.Address)})
	}
	paTypes := make([]int32, 0, len(part.EncPAData))
	for _, pa := range part.EncPAData {
		paTypes = append(paTypes, pa.PADataType)
	}
	return map[string]any{
		"nonceOffset":            part.Nonce - nonce,
		"serviceRealm":           part.SRealm,
		"serviceType":            part.SName.NameType,
		"serviceComponents":      part.SName.NameString,
		"flagLength":             part.Flags.BitLength,
		"flags":                  hex.EncodeToString(part.Flags.Bytes),
		"lastRequests":           last,
		"keyExpiration":          relative(part.KeyExpiration, time.Unix(0, 0)),
		"authOffset":             relative(part.AuthTime, auth),
		"startOffset":            relative(part.StartTime, auth),
		"endOffset":              relative(part.EndTime, end),
		"renewOffset":            relative(part.RenewTill, renew),
		"addresses":              addresses,
		"hasPreauthentication":   part.EncPAData != nil,
		"preauthenticationTypes": paTypes,
	}
}

func relative(value, baseline time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.Unix() - baseline.Unix()
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
