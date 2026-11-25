//go:build ignore

// Serve the synthetic zone to both clients inside their private container.
package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

func main() {
	address := netip.MustParseAddr(os.Args[1]).As4()
	server, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()
	fmt.Println("Synthetic DNS listening on 127.0.0.1:53")

	target := dnsmessage.MustNewName("kdc.test.gokrb5.")
	buffer := make([]byte, 4096)
	for {
		n, peer, err := server.ReadFrom(buffer)
		if err != nil {
			log.Fatal(err)
		}
		var query dnsmessage.Message
		if query.Unpack(buffer[:n]) != nil || len(query.Questions) != 1 {
			continue
		}
		question := query.Questions[0]
		header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET}
		reply := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID: query.ID, Response: true, Authoritative: true, RecursionDesired: query.RecursionDesired,
			},
			Questions: query.Questions,
		}
		name := strings.ToLower(question.Name.String())
		switch {
		case question.Type == dnsmessage.TypeSRV && (name == "_kerberos._udp.test.gokrb5." || name == "_kerberos._tcp.test.gokrb5."):
			reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SRVResource{Port: 88, Target: target}}}
			fmt.Printf("DNS SRV %s -> %s:88\n", name, target)
		case question.Type == dnsmessage.TypeA && name == target.String():
			reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: address}}}
			fmt.Printf("DNS A %s -> MIT fixture address\n", name)
		}
		packet, err := reply.Pack()
		if err != nil {
			log.Fatal(err)
		}
		if _, err := server.WriteTo(packet, peer); err != nil {
			log.Fatal(err)
		}
	}
}
