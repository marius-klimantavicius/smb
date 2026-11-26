// Verify the published and supplemental EncKrbCredPart vectors with pinned gokrb5 v8.4.4.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	input, err := os.ReadFile(os.Args[1])
	check(err == nil, "read metadata fixtures")
	parts := make(map[string]messages.EncKrbCredPart)
	pinned := map[string]string{
		"full":             testdata.MarshaledKRB5enc_cred_part,
		"optional-omitted": testdata.MarshaledKRB5enc_cred_partOptionalsNULL,
	}
	for _, line := range strings.Split(string(input), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, encoded, ok := strings.Cut(line, "\t")
		check(ok, "fixture row")
		part := decode(encoded)
		if expected, ok := pinned[name]; ok {
			check(strings.EqualFold(encoded, expected), name+" matches the published DER")
			delete(pinned, name)
		} else {
			for _, info := range part.TicketInfo {
				check(info.Key.KeyValue != nil && len(info.Key.KeyValue) == 0, "inert key field")
			}
		}
		parts[name] = part
	}
	check(len(pinned) == 0, "both published vectors are present")

	omitted := parts["optional-omitted"]
	check(omitted.Nouce == 0 && omitted.Timestamp.IsZero() && omitted.Usec == 0, "omitted part scalars")
	check(omitted.SAddress.Address == nil && omitted.RAddress.Address == nil, "omitted part addresses")
	bare := omitted.TicketInfo[0]
	check(bare.PRealm == "" && bare.SRealm == "" && bare.PName.NameString == nil && bare.SName.NameString == nil,
		"omitted names and realms")
	check(bare.Flags.Bytes == nil && bare.Flags.BitLength == 0 && bare.CAddr == nil, "omitted flags and address list")
	check(bare.AuthTime.IsZero() && bare.StartTime.IsZero() && bare.EndTime.IsZero() && bare.RenewTill.IsZero(),
		"omitted entry times")

	empty := parts["explicit-empty"]
	check(len(empty.TicketInfo) == 2 && empty.Nouce == 0 && empty.Usec == 0 && empty.Timestamp.IsZero(),
		"explicit zero part integers")
	check(empty.SAddress.AddrType == 0 && empty.SAddress.Address != nil && len(empty.SAddress.Address) == 0,
		"present empty sender address")
	check(empty.RAddress.AddrType == 2 && hex.EncodeToString(empty.RAddress.Address) == "c0000202", "recipient address")
	info := empty.TicketInfo[0]
	check(info.Key.KeyType == -42 && info.PRealm == "" && info.SRealm == "" && info.AuthTime.IsZero(), "empty entry scalars")
	for _, name := range []types.PrincipalName{info.PName, info.SName} {
		check(name.NameType == 0 && name.NameString != nil && len(name.NameString) == 0, "present empty principal components")
	}
	check(info.Flags.Bytes != nil && len(info.Flags.Bytes) == 0 && info.Flags.BitLength == 0, "present empty flags")
	check(info.CAddr != nil && len(info.CAddr) == 0, "present empty client address list")
	short := empty.TicketInfo[1]
	check(short.SRealm == "SERVICE.EXAMPLE" && short.Flags.BitLength == 3 && bytes.Equal(short.Flags.Bytes, []byte{0xa0}),
		"IA5 realm and short flags")
	check(len(short.CAddr) == 2 && short.CAddr[0].AddrType == 2 && short.CAddr[1].AddrType == 24, "ordered client addresses")

	noEntries := parts["empty-ticket-info"]
	check(noEntries.TicketInfo != nil && len(noEntries.TicketInfo) == 0 && noEntries.Nouce == 4294967295 && noEntries.Usec == -1,
		"present empty ticket-info with 64-bit Go integers")
	fmt.Println("Both published EncKrbCredPart vectors and both supplemental fixtures match pinned Go")
}

func decode(encoded string) messages.EncKrbCredPart {
	der, err := hex.DecodeString(encoded)
	check(err == nil, "decode hex")
	var part messages.EncKrbCredPart
	check(part.Unmarshal(der) == nil, "decode standalone credential part")
	return part
}

func check(ok bool, field string) {
	if !ok {
		panic(field)
	}
}
