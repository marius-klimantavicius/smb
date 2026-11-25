// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
// go -C /path/to/gokrb5/v8 run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/tgs_referral_oracle.go
package main

import (
	"bytes"
	"fmt"
	"math"
	"net"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const home, target = "TEST.GOKRB5", "REFERRAL.TEST"
const checksumUsage = keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM

type observedRequest struct {
	request   messages.TGSReq
	replyTime time.Time
}

func main() {
	sourceKDC, targetKDC := listen(), listen()
	defer sourceKDC.Close()
	defer targetKDC.Close()
	cfg := config.New()
	cfg.LibDefaults.UDPPreferenceLimit = 4096
	cfg.LibDefaults.TicketLifetime = time.Hour
	cfg.LibDefaults.RenewLifetime = 2 * time.Hour
	cfg.LibDefaults.Forwardable = true
	cfg.LibDefaults.Canonicalize = true
	cfg.LibDefaults.NoAddresses = true
	cfg.LibDefaults.DefaultTGSEnctypeIDs = []int32{18, 17}
	cfg.Realms = []config.Realm{
		{Realm: home, KDC: []string{sourceKDC.LocalAddr().String()}},
		{Realm: target, KDC: []string{targetKDC.LocalAddr().String()}},
	}
	cl := client.NewWithPassword("testuser1", home, "unused", cfg)
	defer cl.Destroy()
	cname := cl.Credentials.CName()
	service := types.NewPrincipalName(1, "HTTP/referral.fixture")
	initialKey := types.EncryptionKey{KeyType: 17, KeyValue: []byte("initial-key-1234")}
	referralKey := types.EncryptionKey{KeyType: 17, KeyValue: []byte("0123456789abcdef")}
	serviceKey := types.EncryptionKey{KeyType: 17, KeyValue: []byte("fedcba9876543210")}
	ticket := func(realm string, name types.PrincipalName) messages.Ticket {
		return messages.Ticket{TktVNO: 5, Realm: realm, SName: name,
			EncPart: types.EncryptedData{EType: 17, KVNO: 1, Cipher: []byte{1, 2, 3}}}
	}
	initial := ticket(home, types.NewPrincipalName(2, "krbtgt/"+home))
	referral := ticket(home, types.NewPrincipalName(2, "krbtgt/"+target))
	final := ticket(target, service)

	req := must(messages.NewTGSReq(cname, home, cfg, initial, initialKey, service, true))
	originalTill := req.ReqBody.Till
	epoch := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	req.ReqBody.CName.NameType = 2
	req.ReqBody.KDCOptions = types.NewKrbFlags()
	types.SetFlag(&req.ReqBody.KDCOptions, flags.Proxiable)
	types.SetFlag(&req.ReqBody.KDCOptions, flags.PostDated)
	req.ReqBody.From = epoch.Add(2 * time.Minute)
	req.ReqBody.Till = epoch.Add(9 * time.Hour)
	req.ReqBody.RTime = epoch.Add(12 * time.Hour)
	req.ReqBody.Nonce = math.MaxInt32
	req.ReqBody.EType = []int32{17}
	req.ReqBody.Addresses = types.HostAddressesFromNetIPs([]net.IP{net.ParseIP("192.0.2.10")})

	// Authenticate the caller-supplied body before sending it through the pinned exchange.
	profile := must(crypto.GetEtype(initialKey.KeyType))
	auth := must(types.NewAuthenticator(home, cname))
	auth.Cksum = types.Checksum{CksumType: profile.GetHashID(),
		Checksum: must(profile.GetChecksumHash(initialKey.KeyValue, must(req.ReqBody.Marshal()), checksumUsage))}
	ap := must(messages.NewAPReq(initial, initialKey, auth))
	req.PAData = []types.PAData{
		{PADataType: patype.PA_TGS_REQ, PADataValue: must(ap.Marshal())},
		{PADataType: patype.PA_PAC_REQUEST, PADataValue: []byte{0x30, 5, 0xa0, 3, 1, 1, 0xff}},
	}

	source := make(chan observedRequest, 1)
	targetRequest := make(chan observedRequest, 1)
	go func() { source <- serve(sourceKDC, initial, referral, initialKey, referralKey, 1100*time.Millisecond) }()
	go func() { targetRequest <- serve(targetKDC, referral, final, referralKey, serviceKey, 0) }()
	last, reply, err := cl.TGSExchange(req, home, initial, initialKey, 0)
	check(err)
	sourceHop, targetHop := <-source, <-targetRequest
	first, second := sourceHop.request, targetHop.request
	if len(first.PAData) != 2 || first.PAData[1].PADataType != patype.PA_PAC_REQUEST ||
		len(second.PAData) != 1 || !last.Renewal || second.ReqBody.Nonce < 0 || second.ReqBody.Nonce >= math.MaxInt32 ||
		!bytes.Equal(must(last.Marshal()), must(second.Marshal())) ||
		!bytes.Equal(must(reply.Ticket.Marshal()), must(final.Marshal())) ||
		!bytes.Equal(reply.DecryptedEncPart.Key.KeyValue, serviceKey.KeyValue) {
		panic("unexpected TGS referral exchange")
	}
	referralTime := second.ReqBody.Till.Add(-cfg.LibDefaults.TicketLifetime)
	if !second.ReqBody.Till.After(originalTill) ||
		referralTime.Before(sourceHop.replyTime) || referralTime.After(targetHop.replyTime) {
		panic("the referral request did not sample the clock after the first hop")
	}

	fmt.Printf("source %x\n", must(first.ReqBody.Marshal()))
	// Preserve the relative renewal window while normalizing the referral clock and nonce.
	body := second.ReqBody
	normalizedReferralTime := epoch.Add(37 * time.Second)
	body.Till = normalizedReferralTime.Add(cfg.LibDefaults.TicketLifetime)
	body.RTime = normalizedReferralTime.Add(body.RTime.Sub(referralTime))
	body.Nonce = 42
	fmt.Printf("referral %x\n", must(body.Marshal()))
}

func listen() *net.UDPConn {
	conn := must(net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	check(conn.SetDeadline(time.Now().Add(5 * time.Second)))
	return conn
}

func serve(conn *net.UDPConn, granting, issued messages.Ticket, requestKey, issuedKey types.EncryptionKey, delay time.Duration) observedRequest {
	buf := make([]byte, 4096)
	n, remote, err := conn.ReadFromUDP(buf)
	check(err)
	var req messages.TGSReq
	check(req.Unmarshal(buf[:n]))
	if req.ReqBody.Realm != issued.Realm || len(req.PAData) == 0 || req.PAData[0].PADataType != patype.PA_TGS_REQ {
		panic("unexpected request to the referral fixture")
	}
	var ap messages.APReq
	check(ap.Unmarshal(req.PAData[0].PADataValue))
	check(ap.DecryptAuthenticator(requestKey))
	profile := must(crypto.GetEtype(requestKey.KeyType))
	if !bytes.Equal(must(ap.Ticket.Marshal()), must(granting.Marshal())) ||
		!profile.VerifyChecksum(requestKey.KeyValue, must(req.ReqBody.Marshal()), ap.Authenticator.Cksum.Checksum, checksumUsage) {
		panic("TGS request did not authenticate the transmitted body with the expected ticket")
	}
	time.Sleep(delay)
	now := time.Now().UTC().Truncate(time.Second)
	part := messages.EncKDCRepPart{Key: issuedKey, Nonce: req.ReqBody.Nonce, Flags: types.NewKrbFlags(),
		AuthTime: now, EndTime: now.Add(time.Hour), SRealm: issued.Realm, SName: issued.SName}
	enc := must(crypto.GetEncryptedData(must(part.Marshal()), requestKey, keyusage.TGS_REP_ENCPART_SESSION_KEY, 0))
	reply := messages.TGSRep{KDCRepFields: messages.KDCRepFields{PVNO: 5, MsgType: msgtype.KRB_TGS_REP,
		CRealm: home, CName: req.ReqBody.CName, Ticket: issued, EncPart: enc}}
	_, err = conn.WriteToUDP(must(reply.Marshal()), remote)
	check(err)
	return observedRequest{request: req, replyTime: now}
}

func must[T any](value T, err error) T {
	check(err)
	return value
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
