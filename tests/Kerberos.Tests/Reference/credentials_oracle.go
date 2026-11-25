// Command credentials_oracle emits a gokrb5 identity snapshot for compatibility tests.
package main

import (
	"bytes"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/credentials"
)

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "session-ids" {
		sessionIDs(os.Args[2:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "times" {
		identityTimes(os.Args[2:])
		return
	}
	if len(os.Args) == 2 {
		encoded, err := os.ReadFile(os.Args[1])
		if err != nil {
			panic(err)
		}
		b, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
		if err != nil {
			panic(err)
		}
		var c credentials.Credentials
		if err := c.Unmarshal(b); err != nil {
			panic(err)
		}
		fmt.Printf("%s %s %s %v %s %d %v\n", c.UserName(), c.Domain(), c.DisplayName(), c.Authorized("enabled"), c.SessionID(), len(c.Attributes()), c.GetADCredentials().UserID)
		return
	}
	c := credentials.New("alice", "SMB.TEST")
	c.SetDisplayName("Alice Fixture")
	c.SetAuthTime(time.Date(2025, 3, 7, 12, 30, 50, 0, time.UTC))
	c.SetValidUntil(time.Date(2025, 3, 7, 13, 30, 50, 0, time.UTC))
	c.SetAuthenticated(true)
	c.SetAttribute("ou", "test")
	c.SetAttribute("number", int(42))
	c.AddAuthzAttribute("enabled")
	c.AddAuthzAttribute("disabled")
	c.DisableAuthzAttribute("disabled")
	c.SetADCredentials(credentials.ADCredentials{
		GroupMembershipSIDs: []string{"S-1-5-21-1-2-3-513"},
		UserID:              1000,
		PrimaryGroupID:      513,
		LogonDomainName:     "SMB",
		LogonDomainID:       "S-1-5-21-1-2-3",
	})
	b, err := c.Marshal()
	if err != nil {
		panic(err)
	}
	fmt.Printf("%x\n", b)
}

func sessionIDs(args []string) {
	ids := []string{"", "00000000-0000-0000-0000-000000000000", "AABBCCDD-0000-4000-8000-112233445566", "00unique-sess-ions-uuid-unavailable0"}
	if len(args) == 1 {
		data, err := os.ReadFile(args[0])
		must(err)
		rows := strings.Fields(string(data))
		if len(rows) != len(ids) {
			panic("expected a snapshot per session ID")
		}
		for i, row := range rows {
			encoded, err := hex.DecodeString(row)
			must(err)
			var c credentials.Credentials
			must(c.Unmarshal(encoded))
			if c.SessionID() != ids[i] {
				panic(fmt.Sprintf("expected session ID %q, got %q", ids[i], c.SessionID()))
			}
		}
		return
	}

	for _, id := range ids {
		// Go exposes the session ID through gob unmarshaling.
		var seed bytes.Buffer
		must(gob.NewEncoder(&seed).Encode(struct{ Username, Realm, SessionID string }{"fixture", "SMB.TEST", id}))
		var c credentials.Credentials
		must(c.Unmarshal(seed.Bytes()))
		metadata, err := c.JSON()
		must(err)
		var compact bytes.Buffer
		must(json.Compact(&compact, []byte(metadata)))
		snapshot, err := c.Marshal()
		must(err)
		fmt.Printf("%s\t%x\n", compact.String(), snapshot)
	}
}

func identityTimes(args []string) {
	stamps := [][2]time.Time{
		{time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC),
			time.Date(2026, 1, 2, 9, 8, 7, 987654321, time.FixedZone("west", -3*3600-30*60))},
		{time.Date(2026, 1, 2, 0, 0, 15, 1, time.FixedZone("east", 3600+30*60+45)),
			time.Date(2026, 1, 2, 9, 8, 7, 120000009, time.FixedZone("west", -3*3600-30*60-17))},
	}
	var managed []string
	if len(args) == 1 {
		data, err := os.ReadFile(args[0])
		must(err)
		managed = strings.Fields(string(data))
		if len(managed) != len(stamps)*3 {
			panic("expected unedited, auth-edited and expiry-edited snapshots per identity")
		}
	}
	for i, pair := range stamps {
		var seed bytes.Buffer
		must(gob.NewEncoder(&seed).Encode(struct {
			Username, Realm, SessionID string
			Authenticated              bool
			GroupMembership            map[string]bool
		}{"fixture", "SMB.TEST", "identity-times", true, map[string]bool{"enabled": true}}))
		var c credentials.Credentials
		must(c.Unmarshal(seed.Bytes()))
		c.SetAuthTime(pair[0])
		c.SetValidUntil(pair[1])
		snapshot, err := c.Marshal()
		must(err)
		// Read the emitted gob so expected values include Go's handling of negative offset seconds.
		must(c.Unmarshal(snapshot))
		auth, expiry := c.AuthTime(), c.ValidUntil()
		projectedAuth := auth.Truncate(100 * time.Nanosecond)
		if _, offset := auth.Zone(); offset%60 != 0 {
			projectedAuth = projectedAuth.UTC()
		}
		editedExpiry := time.Date(2030, 1, 2, 3, 4, 5, 123456700, time.FixedZone("east", 5*3600+45*60))
		versions := [][2]time.Time{{auth, expiry}, {projectedAuth, expiry}, {auth, editedExpiry}}
		var jsons []string
		for j, version := range versions {
			c.SetAuthTime(version[0])
			c.SetValidUntil(version[1])
			want, err := c.JSON()
			must(err)
			if managed == nil {
				var compact bytes.Buffer
				must(json.Compact(&compact, []byte(want)))
				jsons = append(jsons, compact.String())
				continue
			}
			encoded, err := hex.DecodeString(managed[i*len(versions)+j])
			must(err)
			var got credentials.Credentials
			must(got.Unmarshal(encoded))
			actual, err := got.JSON()
			must(err)
			if actual != want || !sameTime(got.AuthTime(), version[0]) || !sameTime(got.ValidUntil(), version[1]) ||
				!got.Authorized("enabled") || got.Authorized("missing") {
				panic(fmt.Sprintf("identity %d, version %d\nexpected %s\nactual %s", i, j, want, actual))
			}
		}
		if managed == nil {
			fmt.Printf("%x\t%s\n", snapshot, strings.Join(jsons, "\t"))
		}
	}
}

func sameTime(got, want time.Time) bool {
	_, gotOffset := got.Zone()
	_, wantOffset := want.Zone()
	return got.Equal(want) && gotOffset == wantOffset
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
