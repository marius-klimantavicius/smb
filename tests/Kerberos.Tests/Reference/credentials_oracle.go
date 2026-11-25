// Command credentials_oracle emits a gokrb5 identity snapshot for compatibility tests.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/credentials"
)

func main() {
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
