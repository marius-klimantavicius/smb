// Run from the pinned gokrb5 v8.4.4 module using Go 1.26.0.
package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/jcmturner/gokrb5/v8/spnego"
)

func main() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start", "/middle":
			to, code := "/middle", http.StatusTemporaryRedirect
			if r.URL.Path == "/middle" {
				to, code = "/end", http.StatusSeeOther
			}
			w.Header().Set("Location", to)
			w.WriteHeader(code)
			fmt.Fprint(w, "redirect body")
		case "/end":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "%s/%s/%s", r.Method, r.Header.Get("X-Decision"), body)
		}
	}))
	defer server.Close()

	stop := errors.New("application rejected redirect")
	mode := "allow"
	transport := server.Client()
	transport.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		fmt.Printf("%s %s %s %s %d body=%t\n", mode, via[0].URL.Path, next.Method, next.URL.Path, len(via), next.Body != nil)
		if len(via) != 1 || (next.Body != nil) != (next.Method == "POST") {
			panic("unexpected proposed request")
		}
		switch mode {
		case "return":
			return http.ErrUseLastResponse
		case "throw":
			return stop
		}
		if next.Body != nil {
			body, err := io.ReadAll(next.Body)
			next.Body.Close()
			if err != nil || string(body) != "abc" {
				panic("unexpected proposed body")
			}
		}
		next.Header.Set("X-Decision", "allowed")
		return nil
	}
	client := spnego.NewClient(nil, transport, "")
	for _, decision := range []string{"return", "throw", "allow"} {
		mode = decision
		response, err := client.Post(server.URL+"/start", "text/plain", strings.NewReader("abc"))
		if decision == "throw" {
			if !errors.Is(err, stop) || response.StatusCode != 307 {
				panic("unexpected callback error")
			}
			fmt.Println("error with status", response.StatusCode)
			continue
		}
		if err != nil {
			panic(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			panic(err)
		}
		if decision == "allow" && (response.StatusCode != 200 || string(body) != "GET/allowed/abc") ||
			decision == "return" && (response.StatusCode != 307 || string(body) != "redirect body") {
			panic("unexpected response")
		}
		fmt.Printf("%d %s\n", response.StatusCode, body)
	}
	// Two allowed redirects have used slots. Seven more may be followed.
	for i := 0; i < 7; i++ {
		response, err := client.Get(server.URL + "/middle")
		if err != nil || response.StatusCode != 200 {
			panic("early limit")
		}
		response.Body.Close()
	}
	mode = "return"
	response, err := client.Get(server.URL + "/middle")
	if err != nil || response.StatusCode != 303 {
		panic("callback must run before limit")
	}
	response.Body.Close()
	mode = "allow"
	response, err = client.Get(server.URL + "/middle")
	if err == nil || err.Error() != "stopped after 10 redirects" || response.StatusCode != 303 {
		panic("expected limit")
	}
	fmt.Println("limit after nine followed redirects")
}
