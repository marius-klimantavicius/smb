// Run with gokrb5 v8.4.4. Reads a live AP-REQ from stdin and writes only metadata.
package main

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: service_metadata_oracle <test-service-keytab> <client-endpoint>")
	}
	kt, err := keytab.Load(os.Args[1])
	check(err)
	data, err := io.ReadAll(os.Stdin)
	check(err)
	var request messages.APReq
	check(request.Unmarshal(data))
	address, err := types.GetHostAddress(os.Args[2])
	check(err)
	settings := service.NewSettings(kt, service.ClientAddress(address), service.DecodePAC(false))
	ok, _, err := service.VerifyAPREQ(&request, settings)
	check(err)
	if !ok {
		log.Fatal("Go verifier rejected the test request")
	}

	a := request.Authenticator
	t := request.Ticket.DecryptedEncPart
	start := t.StartTime
	if start.IsZero() {
		start = t.AuthTime
	}
	addresses := make([]map[string]any, 0, len(t.CAddr))
	for _, address := range t.CAddr {
		addresses = append(addresses, map[string]any{"Type": address.AddrType, "Address": address.Address})
	}
	var checksumType, subkeyType any
	if a.Cksum.Checksum != nil {
		checksumType = a.Cksum.CksumType
	}
	if a.SubKey.KeyValue != nil {
		subkeyType = a.SubKey.KeyType
	}

	// Evaluate PAC separately so MIT tickets without an AD logon buffer remain comparable.
	var verifiedPAC any
	if present, pac, err := request.Ticket.GetPACType(kt, nil, log.New(io.Discard, "", 0)); present && err == nil {
		info := pac.KerbValidationInfo
		verifiedPAC = map[string]any{
			"EffectiveName": info.EffectiveName.Value, "UserId": info.UserID, "PrimaryGroupId": info.PrimaryGroupID,
			"GroupSids": append([]string{}, info.GetGroupMembershipSIDs()...),
		}
	}
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{
		"Ticket": map[string]any{
			"Version": request.Ticket.TktVNO, "Realm": request.Ticket.Realm, "Service": principal(request.Ticket.SName),
			"ClientRealm": t.CRealm, "Client": principal(t.CName), "Flags": t.Flags.Bytes, "BitLength": t.Flags.BitLength,
			"Transited": map[string]any{"Type": t.Transited.TRType, "Contents": append([]byte{}, t.Transited.Contents...)},
			"AuthTime":  t.AuthTime.Unix(), "EncodedStartTime": optionalTime(t.StartTime), "StartTime": start.Unix(),
			"EndTime": t.EndTime.Unix(), "RenewUntil": optionalTime(t.RenewTill),
			"Addresses": addresses, "AuthorizationDataTypes": authorizationTypes(t.AuthorizationData),
		},
		"Authenticator": map[string]any{
			"Version": a.AVNO, "Realm": a.CRealm, "Client": principal(a.CName), "Time": a.CTime.Unix(),
			"Microseconds": a.Cusec, "SequenceNumber": a.SeqNumber, "ChecksumType": checksumType, "SubkeyType": subkeyType,
			"HasAuthorizationData": a.AuthorizationData != nil, "AuthorizationDataTypes": authorizationTypes(a.AuthorizationData),
		},
		"Pac": verifiedPAC,
	}))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func principal(name types.PrincipalName) map[string]any {
	return map[string]any{"Type": name.NameType, "Components": name.NameString}
}

func optionalTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.Unix()
}

func authorizationTypes(data types.AuthorizationData) []int32 {
	ids := make([]int32, 0, len(data))
	for _, entry := range data {
		ids = append(ids, entry.ADType)
	}
	return ids
}
