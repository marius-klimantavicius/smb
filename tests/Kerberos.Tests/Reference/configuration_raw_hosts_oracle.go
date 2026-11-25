// Command configuration_raw_hosts_oracle checks raw host lookups in the pinned gokrb5 module.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"golang.org/x/net/dns/dnsmessage"
)

type lookup func(string, bool) (int, map[int]string, error)

func main() {
	c := config.New()
	c.LibDefaults.DefaultRealm = "DUP.TEST"
	c.Realms = []config.Realm{
		{Realm: "DUP.TEST", KDC: []string{"ignored"}, KPasswdServer: []string{"Password.Test.:kpasswd ", "Portless.Test"}},
		{Realm: "DUP.TEST", KDC: []string{"MiXeD.Kdc.:kerberos", "padded.test:00088", "portless.test"}},
		{Realm: "ADMIN.TEST", AdminServer: []string{"MiXeD.Admin.:kadmin", "empty.test:", ":arbitrary", "[2001:db8::1%eth0]:kadmin", "portless", "[::1]", "bad.test:749]"}},
	}
	checkHosts(c.GetKDCs, "", true, false, "MiXeD.Kdc.:kerberos", "padded.test:00088", "portless.test")
	checkHosts(c.GetKpasswdServers, "DUP.TEST", true, false, "Password.Test.:kpasswd ", "Portless.Test")
	checkHosts(c.GetKpasswdServers, "ADMIN.TEST", false, false, "2001:db8::1%eth0:464", ":464", "MiXeD.Admin.:464", "empty.test:464")
	checkError(c.GetKDCs, "MISSING.TEST", "no KDCs defined in configuration for realm MISSING.TEST")
	checkError(c.GetKpasswdServers, "", "no kpasswd or kadmin defined in configuration for realm ")

	parsed, err := config.NewFromString(`[realms]
PARSED.TEST = {
    kdc = Parsed.Kdc
    kdc = Marked.Kdc:kdc *
    kdc = ignored.test
    admin_server = [2001:db8::10]:kadmin
    admin_server = Parsed.Admin
}
`)
	must(err)
	checkHosts(parsed.GetKDCs, "PARSED.TEST", false, false, "Marked.Kdc:kdc ", "Parsed.Kdc:88")
	checkHosts(parsed.GetKpasswdServers, "PARSED.TEST", true, false, "Parsed.Admin:464", "[2001:464")
	checkDNS(c)
	fmt.Println("Pinned Go configuration host and loopback DNS checks passed.")
}

func checkHosts(find lookup, realm string, tcp, ordered bool, want ...string) {
	count, hosts, err := find(realm, tcp)
	must(err)
	got := make([]string, count)
	for i := range got {
		got[i] = hosts[i+1]
	}
	if !ordered {
		slices.Sort(got)
		slices.Sort(want)
	}
	if count != len(hosts) || !slices.Equal(got, want) {
		panic(fmt.Sprintf("realm %q: count %d, hosts %v, want %v", realm, count, got, want))
	}
}

func checkError(find lookup, realm, message string) {
	count, hosts, err := find(realm, true)
	if count != 0 || hosts == nil || len(hosts) != 0 || err == nil || err.Error() != message {
		panic(fmt.Sprintf("realm %q: count %d, hosts %v, error %v", realm, count, hosts, err))
	}
}

func checkDNS(c *config.Config) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer server.Close()
	must(server.SetDeadline(time.Now().Add(5 * time.Second)))
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "udp4", server.LocalAddr().String())
	}}
	go func() {
		answer(server, "_kerberos._tcp.DNS.TEST.", dnsmessage.RCodeSuccess,
			srv("Second.Kdc.Test.", 1088, 20), srv("First.Kdc.Test.", 88, 10))
		answer(server, "_kpasswd._udp.DNS.TEST.", dnsmessage.RCodeSuccess,
			srv("Second.Password.Test.", 1464, 20), srv("First.Password.Test.", 464, 10))
		answer(server, "_kpasswd._tcp.", dnsmessage.RCodeSuccess, srv(".", 0, 0))
		answer(server, "_kerberos._udp.EMPTY.DNS.TEST.", dnsmessage.RCodeSuccess)
		answer(server, "_kpasswd._udp.DNS.TEST.", dnsmessage.RCodeSuccess)
		answer(server, "_kpasswd._tcp.DNS.TEST.", dnsmessage.RCodeNameError)
	}()

	c.LibDefaults.DefaultRealm = "DNS.TEST."
	c.LibDefaults.DNSLookupKDC = true
	c.Realms = []config.Realm{
		{Realm: "DNS.TEST.", KDC: []string{"ignored"}, KPasswdServer: []string{"ignored"}},
		{Realm: "DNS.TEST."},
		{Realm: "CONFIGURED.TEST", KDC: []string{"Configured.Test.:kerberos"}},
	}
	checkHosts(c.GetKDCs, "CONFIGURED.TEST", false, true, "Configured.Test.:kerberos")
	checkHosts(c.GetKDCs, "", true, true, "First.Kdc.Test:88", "Second.Kdc.Test:1088")
	checkHosts(c.GetKpasswdServers, "DNS.TEST.", false, true, "First.Password.Test:464", "Second.Password.Test:1464")
	checkHosts(c.GetKpasswdServers, "", true, true, ":0")
	checkDNSNotFound(c.GetKDCs, "EMPTY.DNS.TEST.", false)
	checkDNSNotFound(c.GetKpasswdServers, "DNS.TEST.", false)
	checkDNSNotFound(c.GetKpasswdServers, "DNS.TEST.", true)
}

func checkDNSNotFound(find lookup, realm string, tcp bool) {
	count, hosts, err := find(realm, tcp)
	var dnsError *net.DNSError
	if count != 0 || len(hosts) != 0 || !errors.As(err, &dnsError) || !dnsError.IsNotFound {
		panic(fmt.Sprintf("realm %q: count %d, hosts %v, error %v", realm, count, hosts, err))
	}
}

func srv(target string, port, priority uint16) *dnsmessage.SRVResource {
	return &dnsmessage.SRVResource{Target: dnsmessage.MustNewName(target), Port: port, Priority: priority}
}

func answer(server *net.UDPConn, name string, code dnsmessage.RCode, records ...*dnsmessage.SRVResource) {
	buf := make([]byte, 512)
	n, peer, err := server.ReadFromUDP(buf)
	must(err)
	var query dnsmessage.Message
	must(query.Unpack(buf[:n]))
	if len(query.Questions) != 1 || query.Questions[0].Name.String() != name || query.Questions[0].Type != dnsmessage.TypeSRV {
		panic(fmt.Sprintf("wanted %s, got %v", name, query.Questions))
	}
	reply := dnsmessage.Message{
		Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true, RCode: code}, Questions: query.Questions,
	}
	for _, record := range records {
		reply.Answers = append(reply.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: record,
		})
	}
	message, err := reply.Pack()
	must(err)
	_, err = server.WriteToUDP(message, peer)
	must(err)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
