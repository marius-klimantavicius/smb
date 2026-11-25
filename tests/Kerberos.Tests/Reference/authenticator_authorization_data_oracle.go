// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
// GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/authenticator_authorization_data_oracle.go
package main

import (
	"fmt"
	"reflect"
	"time"

	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	for _, fixture := range []struct {
		name string
		data types.AuthorizationData
	}{
		{"absent", nil},
		{"empty", types.AuthorizationData{}},
		{"populated", types.AuthorizationData{
			{ADType: 16500, ADData: []byte{0x00, 0x80, 0xff}},
			{ADType: 16501, ADData: []byte{}},
		}},
	} {
		authenticator := types.Authenticator{
			AVNO: 5, CRealm: "EXAMPLE.TEST", CName: types.NewPrincipalName(1, "synthetic/user"),
			CTime: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), Cusec: 123456,
			AuthorizationData: fixture.data,
		}
		before, err := authenticator.Marshal()
		check(err)
		var decoded types.Authenticator
		check(decoded.Unmarshal(before))
		if !reflect.DeepEqual(decoded.AuthorizationData, fixture.data) {
			panic("authorization data changed after decoding: " + fixture.name)
		}
		after, err := decoded.Marshal()
		check(err)
		fmt.Printf("%s\t%X\t%X\n", fixture.name, before, after)
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
