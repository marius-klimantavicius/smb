// Run with Go 1.26.0 from the gokrb5/v8 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
// Redirect standard output to host-addresses.txt.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/types"
)

func describe(address types.HostAddress) string {
	return fmt.Sprintf("%d:%x", address.AddrType, address.Address)
}

func main() {
	for _, input := range []string{
		"127.0.0.1:88", "127.0.0.1:", "127.0.0.1:kdc", "127.0.0.1:65536", "127.0.0.1:0",
		"127.0.0.1:-1", "127.0.0.1: space", "127.0.0.1:tab\tport", "127.0.0.1:\x00", "[127.0.0.1]:kdc",
		"[::ffff:127.0.0.1]:x", "[::FFFF:7f00:1]:", "[::127.0.0.1]:x", "[2001:db8::192.0.2.1]:x",
		"[2001:DB8::1]:88", "[::]:88", "[::1]:88",
		"127.1:88", "192.168.001.1:88", "0x7f000001:88", "2130706433:88", "256.0.0.1:88",
		"[::ffff:127.0.00.1]:88", "[fe80::1%lo]:88", "[fe80::1%0]:88", "[::1/128]:88", "[:::1]:88", "[00000::1]:88",
		"127.0.0.1", "::1:88", "[::1]", "[::1:88", "[::1]88", "[::1]:kdc:extra", "127.0.0.1:[88]",
		"[[::1]]:88", "[::1]:88]", "localhost:88", " 127.0.0.1:88", "127.0.0.1 :88", "[::1\x00]:88", ":88", "[]:88", "",
	} {
		address, err := types.GetHostAddress(input)
		result := "invalid"
		if err == nil {
			result = describe(address)
		}
		encoded, _ := json.Marshal(input)
		fmt.Printf("parse\t%s\t%s\n", result, encoded)
	}

	ips := []net.IP{net.ParseIP("::ffff:192.0.2.1"), net.IPv6loopback, nil, net.IPv4(192, 0, 2, 1)}
	converted := types.HostAddressesFromNetIPs(ips)
	var values []string
	for _, item := range converted {
		values = append(values, describe(item))
	}
	fmt.Printf("from-ips\t%s\n", strings.Join(values, ","))

	a := types.HostAddressFromNetIP(net.ParseIP("192.0.2.1"))
	b := types.HostAddressFromNetIP(net.ParseIP("192.0.2.2"))
	copyOfA := types.HostAddressFromNetIP(net.ParseIP("192.0.2.1"))
	otherType := types.HostAddress{AddrType: 24, Address: copyOfA.Address}
	first := types.HostAddresses{a, b}
	duplicates := []types.HostAddress{copyOfA, copyOfA}
	fmt.Printf("matches-bytes\t%t\n", a.Equal(copyOfA))
	fmt.Printf("matches-type\t%t\n", a.Equal(otherType))
	fmt.Printf("contains-equal\t%t\n", types.HostAddressesContains(first, copyOfA))
	fmt.Printf("contains-different-type\t%t\n", first.Contains(otherType))
	fmt.Printf("contains-empty\t%t\n", types.HostAddressesContains(nil, a))
	fmt.Printf("equal-reordered\t%t\n", types.HostAddressesEqual(first, []types.HostAddress{b, copyOfA}))
	fmt.Printf("equal-duplicate-second\t%t\n", first.Equal(duplicates))
	fmt.Printf("equal-duplicate-first\t%t\n", types.HostAddressesEqual(duplicates, first))
	fmt.Printf("equal-different-count\t%t\n", types.HostAddressesEqual(first, []types.HostAddress{copyOfA}))
	fmt.Printf("equal-empty\t%t\n", types.HostAddressesEqual(nil, []types.HostAddress{}))

	v6 := types.HostAddressFromNetIP(net.ParseIP("2001:db8::1"))
	v6Loopback := types.HostAddressFromNetIP(net.IPv6loopback)
	binary := types.HostAddress{AddrType: 7, Address: []byte{4, 2, 0, 255}}
	text := types.HostAddress{AddrType: 7, Address: []byte{4, 3, 'a', 'b', 'c'}}
	for _, test := range []struct {
		name      string
		addresses types.HostAddresses
	}{
		{"nil", nil},
		{"empty", types.HostAddresses{}},
		{"ipv4", types.HostAddresses{a}},
		{"ipv6", types.HostAddresses{v6}},
		{"mixed", types.HostAddresses{v6Loopback, a, v6, b, a, binary, text}},
	} {
		der, err := asn1.Marshal(test.addresses)
		if err != nil {
			panic(err)
		}
		var decoded types.HostAddresses
		rest, err := asn1.Unmarshal(der, &decoded)
		if err != nil || len(rest) != 0 || len(decoded) != len(test.addresses) {
			panic(fmt.Sprintf("could not decode %s: %v", test.name, err))
		}
		for i, address := range decoded {
			if !address.Equal(test.addresses[i]) {
				panic(fmt.Sprintf("decoded %s address %d differs", test.name, i))
			}
		}
		fmt.Printf("sequence-%s\t%x\n", test.name, der)
	}

	for _, test := range []struct {
		name    string
		address types.HostAddress
	}{
		{"binary", binary},
		{"text", text},
	} {
		payload, err := test.address.GetAddress()
		if err != nil {
			panic(err)
		}
		fmt.Printf("legacy-%s\t%x\n", test.name, payload)
	}
}
