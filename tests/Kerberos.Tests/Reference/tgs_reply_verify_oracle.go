// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	const realm = "FIXTURE.TEST"
	now := time.Now().UTC()
	cfg := config.New()
	cfg.LibDefaults.Clockskew = 5 * time.Minute
	client := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "fixture")
	service := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.fixture.test")
	alias := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/canonical.fixture.test")
	a := types.HostAddress{AddrType: 2, Address: []byte{192, 0, 2, 1}}
	b := types.HostAddress{AddrType: 2, Address: []byte{192, 0, 2, 2}}
	request := messages.TGSReq{KDCReqFields: messages.KDCReqFields{
		PVNO: 5, MsgType: msgtype.KRB_TGS_REQ,
		ReqBody: messages.KDCReqBody{
			CName: client, SName: service, Realm: realm, Nonce: 42,
			Till: now.Add(time.Hour), Addresses: []types.HostAddress{a, b},
		},
	}}
	reply := messages.TGSRep{KDCRepFields: messages.KDCRepFields{
		PVNO: 5, MsgType: msgtype.KRB_TGS_REP, CName: client, CRealm: realm,
		Ticket: messages.Ticket{TktVNO: 5, Realm: realm, SName: service},
		DecryptedEncPart: messages.EncKDCRepPart{
			Nonce: 42, SRealm: realm, SName: service, CAddr: []types.HostAddress{a, b},
			AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour),
		},
	}}

	cases := []struct {
		name string
		edit func(*messages.TGSReq, *messages.TGSRep)
	}{
		{"valid", func(*messages.TGSReq, *messages.TGSRep) {}},
		{"client-name", func(_ *messages.TGSReq, r *messages.TGSRep) {
			r.CName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "Fixture")
		}},
		{"client-name-type", func(_ *messages.TGSReq, r *messages.TGSRep) { r.CName.NameType = nametype.KRB_NT_SRV_INST }},
		{"ticket-realm", func(_ *messages.TGSReq, r *messages.TGSRep) { r.Ticket.Realm = "OTHER.TEST" }},
		{"service-realm", func(_ *messages.TGSReq, r *messages.TGSRep) { r.DecryptedEncPart.SRealm = "OTHER.TEST" }},
		{"nonce", func(_ *messages.TGSReq, r *messages.TGSRep) { r.DecryptedEncPart.Nonce++ }},
		{"service-alias", func(_ *messages.TGSReq, r *messages.TGSRep) { r.Ticket.SName, r.DecryptedEncPart.SName = alias, alias }},
		{"addresses-reordered", func(_ *messages.TGSReq, r *messages.TGSRep) { r.DecryptedEncPart.CAddr = []types.HostAddress{b, a} }},
		{"address-count", func(_ *messages.TGSReq, r *messages.TGSRep) { r.DecryptedEncPart.CAddr = []types.HostAddress{a} }},
		{"address-value", func(_ *messages.TGSReq, r *messages.TGSRep) {
			r.DecryptedEncPart.CAddr = []types.HostAddress{a, {AddrType: 2, Address: []byte{192, 0, 2, 3}}}
		}},
		{"reply-addresses-omitted", func(_ *messages.TGSReq, r *messages.TGSRep) { r.DecryptedEncPart.CAddr = nil }},
		{"unsolicited-addresses", func(q *messages.TGSReq, _ *messages.TGSRep) { q.ReqBody.Addresses = nil }},
		{"timestamps-past", func(_ *messages.TGSReq, r *messages.TGSRep) {
			r.DecryptedEncPart.AuthTime, r.DecryptedEncPart.StartTime = now.Add(-10*time.Minute), now.Add(-10*time.Minute)
		}},
		{"timestamps-future", func(_ *messages.TGSReq, r *messages.TGSRep) {
			r.DecryptedEncPart.AuthTime, r.DecryptedEncPart.StartTime = now.Add(10*time.Minute), now.Add(10*time.Minute)
		}},
		{"fresh-start", func(_ *messages.TGSReq, r *messages.TGSRep) { r.DecryptedEncPart.AuthTime = now.Add(-10 * time.Minute) }},
		{"fresh-auth", func(_ *messages.TGSReq, r *messages.TGSRep) {
			r.DecryptedEncPart.StartTime = now.Add(-10 * time.Minute)
		}},
		{"start-omitted", func(_ *messages.TGSReq, r *messages.TGSRep) { r.DecryptedEncPart.StartTime = time.Time{} }},
		{"stale-auth-start-omitted", func(_ *messages.TGSReq, r *messages.TGSRep) {
			r.DecryptedEncPart.AuthTime, r.DecryptedEncPart.StartTime = now.Add(-10*time.Minute), time.Time{}
		}},
		{"request-client-omitted", func(q *messages.TGSReq, _ *messages.TGSRep) { q.ReqBody.CName = types.PrincipalName{} }},
	}
	for _, test := range cases {
		q, r := request, reply
		test.edit(&q, &r)
		ok, err := r.Verify(cfg, q)
		fmt.Printf("%s\t%t\t%v\n", test.name, ok, err)
	}
}
