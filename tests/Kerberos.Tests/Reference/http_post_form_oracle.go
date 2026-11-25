// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"

	"github.com/jcmturner/gokrb5/v8/spnego"
)

func main() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || len(r.Header.Values("Authorization")) != 0 {
			http.Error(w, "expected an unauthenticated POST body", http.StatusBadRequest)
			return
		}
		w.Header()["Content-Type"] = r.Header.Values("Content-Type")
		w.Write(body)
	}))
	defer server.Close()

	client := spnego.NewClient(nil, server.Client(), "")
	values := url.Values{}
	for _, field := range [][2]string{
		{"z", "first value"},
		{"\U0001F600", "supplementary"},
		{"a", ""},
		{"", "empty key"},
		{"z", "second+value"},
		{"é", "雪😀"},
		{"a +&=%?/~*!'()\t", " +&=%?/~*!'()\r\n\x00"},
		{"\uE000", "BMP"},
		{"", ""},
		{"z", "third%value"},
		{"a", "after empty"},
	} {
		values.Add(field[0], field[1])
	}
	capture(client, server.URL, "mixed", values)
	capture(client, server.URL, "empty", url.Values{})
}

func capture(client *spnego.Client, address, name string, values url.Values) {
	response, err := client.PostForm(address, values)
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		panic(response.Status)
	}
	contentTypes := response.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		panic("expected exactly one Content-Type header")
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		panic(err)
	}
	bodyHex := fmt.Sprintf("%X", body)
	if len(body) == 0 {
		bodyHex = "-"
	}
	fmt.Printf("%s\t%s\t%s\n", name, contentTypes[0], bodyHex)
}
