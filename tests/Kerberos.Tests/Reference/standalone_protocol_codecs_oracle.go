// Run from the pinned gokrb5 v8 module and redirect stdout to standalone-protocol-codecs.txt.
package main

import (
	"bytes"
	"fmt"
	"reflect"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	const realm = "PORT.TEST"
	authTime := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	endTime := authTime.Add(time.Hour)
	flags := asn1.BitString{Bytes: []byte{0x80, 0, 0, 0, 0x08}, BitLength: 37}
	key := types.EncryptionKey{KeyType: -123, KeyValue: []byte{0, 0xff}}
	client := types.PrincipalName{NameType: 1, NameString: []string{"alice", ""}}
	service := types.PrincipalName{NameType: 2, NameString: []string{"HTTP", "host.port.test"}}
	transited := messages.TransitedEncoding{TRType: -1, Contents: []byte{0, 0xff, 0x80}}
	firstAddress := types.HostAddress{AddrType: 2, Address: []byte{192, 0, 2, 1}}
	addresses := types.HostAddresses{firstAddress, {AddrType: 20, Address: []byte{0, 0xff}}, firstAddress}
	nested, err := asn1.Marshal(types.AuthorizationData{{ADType: 16500, ADData: []byte{1}}})
	check(err)
	authorization := types.AuthorizationData{
		{ADType: 1, ADData: nested},
		{ADType: -7, ADData: []byte{}},
		{ADType: 1, ADData: []byte{0, 0xff}},
	}

	fmt.Println("# Synthetic DER from gokrb5 47cd2e7744531465a983bf457bac38e6ad8f4684")
	fmt.Println("# Tab-separated model, presence case, and DER. Populated lists contain duplicates in wire order.")
	for _, fixture := range []struct {
		name          string
		addresses     types.HostAddresses
		authorization types.AuthorizationData
	}{
		{"omitted", nil, nil},
		{"empty", types.HostAddresses{}, types.AuthorizationData{}},
		{"addresses-only", addresses, nil},
		{"authorization-only", nil, authorization},
		{"populated", addresses, authorization},
	} {
		ticket := messages.EncTicketPart{
			Flags: flags, Key: key, CRealm: realm, CName: client, Transited: transited,
			AuthTime: authTime, EndTime: endTime, CAddr: fixture.addresses, AuthorizationData: fixture.authorization,
		}
		if fixture.name == "populated" {
			ticket.StartTime = authTime.Add(time.Second)
			ticket.RenewTill = endTime.Add(time.Hour)
		}
		der, err := asn1.Marshal(ticket)
		check(err)
		der = asn1tools.AddASNAppTag(der, asnAppTag.EncTicketPart)
		var decoded messages.EncTicketPart
		check(decoded.Unmarshal(der))
		if !reflect.DeepEqual(decoded, ticket) {
			panic("ticket part changed on decode: " + fixture.name)
		}
		fmt.Printf("ticket-part\t%s\t%x\n", fixture.name, der)

		if fixture.name == "addresses-only" || fixture.name == "authorization-only" {
			continue
		}
		request := messages.KDCReqBody{
			KDCOptions: flags, Realm: realm, Till: endTime, Nonce: 42,
			EType: []int32{17}, Addresses: fixture.addresses,
		}
		der, err = request.Marshal()
		check(err)
		var decodedRequest messages.KDCReqBody
		check(decodedRequest.Unmarshal(der))
		reencoded, err := decodedRequest.Marshal()
		check(err)
		if !reflect.DeepEqual(decodedRequest.Addresses, request.Addresses) || !bytes.Equal(reencoded, der) {
			panic("KDC request addresses changed on round trip: " + fixture.name)
		}
		fmt.Printf("kdc-request-body\t%s\t%x\n", fixture.name, der)

		reply := messages.EncKDCRepPart{
			Key: key, Nonce: 42, Flags: flags, AuthTime: authTime, EndTime: endTime,
			SRealm: realm, SName: service, CAddr: fixture.addresses,
		}
		der, err = reply.Marshal()
		check(err)
		var decodedReply messages.EncKDCRepPart
		check(decodedReply.Unmarshal(der))
		reencoded, err = decodedReply.Marshal()
		check(err)
		if !reflect.DeepEqual(decodedReply.CAddr, reply.CAddr) || !bytes.Equal(reencoded, der) {
			panic("KDC reply addresses changed on round trip: " + fixture.name)
		}
		fmt.Printf("kdc-reply-part\t%s\t%x\n", fixture.name, der)
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
