// Command http_cookie_oracle exercises the pinned Gorilla session store.
package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/gorilla/sessions"
	"github.com/jcmturner/gokrb5/v8/credentials"
)

const (
	cookieName  = "gokrb5"
	identityKey = "github.com/jcmturner/gokrb5/v8/sessionCredentials"
)

var (
	signing    = []byte("fixture-only-authentication-key!")
	encryption = []byte("fixture-AES-key!")
)

func main() {
	r := httptest.NewRequest("GET", "http://localhost/", nil)
	if len(os.Args) == 2 {
		encoded, err := os.ReadFile(os.Args[1])
		check(err)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: strings.TrimSpace(string(encoded))})
		s, err := sessions.NewCookieStore(signing, encryption).Get(r, cookieName)
		check(err)
		var c credentials.Credentials
		check(c.Unmarshal(s.Values[identityKey].([]byte)))
		fmt.Printf("%s %s %v %s\n", c.UserName(), c.Domain(), c.Authenticated(), c.SessionID())
		return
	}

	now := time.Now().UTC().Truncate(time.Second)
	c := credentials.New("http-fixture", "SMB.TEST")
	c.SetDisplayName("Fixture Account")
	c.SetAuthenticated(true)
	c.SetAuthTime(now.Add(-time.Minute))
	c.SetValidUntil(now.Add(time.Hour))
	c.AddAuthzAttribute("test-group")
	c.AddAuthzAttribute("disabled-group")
	c.DisableAuthzAttribute("disabled-group")
	c.SetADCredentials(credentials.ADCredentials{
		UserID: 1000, GroupMembershipSIDs: []string{"S-1-5-21-1-2-3-513"},
	})
	encoded, err := c.Marshal()
	check(err)
	for _, blockKey := range [][]byte{nil, encryption} {
		w := httptest.NewRecorder()
		store := sessions.NewCookieStore(signing, blockKey)
		s, err := store.Get(r, cookieName)
		check(err)
		s.Values[identityKey] = encoded
		check(s.Save(r, w))
		value := w.Result().Cookies()[0].Value
		envelope, err := base64.URLEncoding.DecodeString(value)
		check(err)
		fmt.Printf("%s %s %s\n", strings.SplitN(string(envelope), "|", 2)[0], c.SessionID(), value)
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
