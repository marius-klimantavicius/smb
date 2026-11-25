// Command ccache_identity_oracle compares FILE cache identities with pinned gokrb5.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
)

type identityMaps struct {
	Attributes      map[string]interface{}
	GroupMembership map[string]bool
}

func main() {
	if len(os.Args) == 2 {
		encoded, err := os.ReadFile(os.Args[1])
		must(err)
		rows := strings.Fields(string(encoded))
		if len(rows) != 1 && len(rows) != 4 {
			panic("expected a cache identity gob or four map variants")
		}
		for i, row := range rows {
			data, err := hex.DecodeString(row)
			must(err)
			var identity credentials.Credentials
			must(identity.Unmarshal(data))
			check(&identity)
			checkMaps(data, i&1 != 0, i&2 != 0)
		}
		return
	}

	cacheData := bytes.NewBuffer([]byte{5, 4, 0, 0}) // FILE v4 with an empty header.
	must(binary.Write(cacheData, binary.BigEndian, []int32{nametype.KRB_NT_SRV_INST, 2}))
	for _, name := range []string{"SMB.TEST", "fixture", "agent"} {
		must(binary.Write(cacheData, binary.BigEndian, uint32(len(name))))
		cacheData.WriteString(name)
	}
	var cache credentials.CCache
	must(cache.Unmarshal(cacheData.Bytes()))
	first, second := cache.GetClientCredentials(), cache.GetClientCredentials()
	if first == second {
		panic("cache reused the credentials object")
	}
	first.SetUserName("changed")
	check(second)
	metadata, err := second.JSON()
	must(err)
	var compact bytes.Buffer
	must(json.Compact(&compact, []byte(metadata)))
	snapshot, err := second.Marshal()
	must(err)
	checkMaps(snapshot, false, false)

	var empty bytes.Buffer
	must(gob.NewEncoder(&empty).Encode(identityMaps{
		Attributes: make(map[string]interface{}), GroupMembership: make(map[string]bool),
	}))
	checkMaps(empty.Bytes(), true, true)
	fmt.Printf("%x\n%s\n%x\n%x\n", cacheData.Bytes(), compact.String(), snapshot, empty.Bytes())
}

func check(identity *credentials.Credentials) {
	name := identity.CName()
	if identity.UserName() != "fixture/agent" || identity.Realm() != "SMB.TEST" ||
		name.NameType != nametype.KRB_NT_SRV_INST || len(name.NameString) != 2 ||
		name.NameString[0] != "fixture" || name.NameString[1] != "agent" ||
		identity.DisplayName() != "" || identity.SessionID() != "" || identity.Human() ||
		identity.HasKeytab() || identity.HasPassword() || identity.Authenticated() ||
		!identity.AuthTime().IsZero() || !identity.ValidUntil().IsZero() ||
		len(identity.Attributes()) != 0 || len(identity.AuthzAttributes()) != 0 {
		panic("unexpected cache identity metadata")
	}
}

func checkMaps(data []byte, attributesPresent, groupsPresent bool) {
	var maps identityMaps
	must(gob.NewDecoder(bytes.NewReader(data)).Decode(&maps))
	if (maps.Attributes != nil) != attributesPresent || (maps.GroupMembership != nil) != groupsPresent ||
		len(maps.Attributes) != 0 || len(maps.GroupMembership) != 0 {
		panic(fmt.Sprintf("unexpected cache identity maps (attributes nil: %t, group membership nil: %t)",
			maps.Attributes == nil, maps.GroupMembership == nil))
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
