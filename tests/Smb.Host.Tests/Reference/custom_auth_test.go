package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
)

func TestFileCredentialsPortOracle(t *testing.T) {
	var users []userEntry
	err := json.Unmarshal([]byte(`[
		{"USERNAME":"guest", "PassWord":"first"},
		{"Domain":"", "UserName":"GUEST", "password":"later"},
		{"DoMaIn":"WORKGROUP", "UsErNaMe":"alice", "PaSsWoRd":"example"},
		{"doMAIN":"workgroup", "username":"ALICE", "password":"override"},
		{"domain":null, "username":"Kelly"}
	]`), &users)
	if err != nil {
		t.Fatal(err)
	}
	lookup := &fileLookup{users: users}
	for _, test := range []struct{ domain, user, password, configuredUser, configuredDomain string }{
		{"", "GUEST", "first", "guest", ""},
		{"workgroup", "ALICE", "example", "alice", "WORKGROUP"},
		{"", "KELLY", "", "Kelly", ""},
	} {
		actual, err := lookup.LookupNTOWFv2(context.Background(), test.domain, test.user)
		expected := ntlmssp.NTOWFv2(test.password, test.configuredUser, test.configuredDomain)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("first-match credentials for %s/%s: %v", test.domain, test.user, err)
		}
	}
}
