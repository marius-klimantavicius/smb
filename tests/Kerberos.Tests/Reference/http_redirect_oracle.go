// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/spnego"
)

const sample = "sample upload"

func main() {
	for _, method := range []string{"GET", "HEAD", "POST"} {
		body := "-"
		if method == "POST" {
			body = "text"
		}
		for _, flow := range []string{"301", "302", "303", "307", "308", "302,307,308", "307,308,303,301"} {
			capture(method, body, flow)
		}
	}
	capture("POST", "tagged", "308,303")
	capture("POST", "tagged", "301,308")
}

func capture(method, body, flow string) {
	statuses := strings.Split(flow, ",")
	hops := make(chan string, len(statuses)+1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hop, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil || hop < 0 || hop > len(statuses) {
			http.Error(w, "unexpected hop", http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Authorization") != "" {
			http.Error(w, "expected an unauthenticated request", http.StatusBadRequest)
			return
		}
		hops <- strings.Join([]string{
			r.Method, field(fmt.Sprintf("%X", data)), field(r.Header.Get("Content-Type")),
			field(r.Header.Get("Content-Language")), field(r.Header.Get("Content-Disposition")),
			field(r.Header.Get("Content-Length")), field(strings.Join(r.TransferEncoding, ",")),
		}, "|")
		if hop < len(statuses) {
			status, _ := strconv.Atoi(statuses[hop])
			w.Header().Set("Location", strconv.Itoa(hop+1))
			w.WriteHeader(status)
		}
	}))
	defer server.Close()

	httpClient := server.Client()
	httpClient.Timeout = 5 * time.Second
	client := spnego.NewClient(nil, httpClient, "")
	address := server.URL + "/0"
	var response *http.Response
	var err error
	switch {
	case method == "GET":
		response, err = client.Get(address)
	case method == "HEAD":
		response, err = client.Head(address)
	case body == "text":
		response, err = client.Post(address, "text/plain", strings.NewReader(sample))
	case body == "tagged":
		var request *http.Request
		request, err = http.NewRequest(method, address, strings.NewReader(sample))
		if err != nil {
			panic(err)
		}
		request.Header.Set("Content-Type", "text/plain")
		request.Header.Set("Content-Language", "en")
		request.Header.Set("Content-Disposition", "inline")
		response, err = client.Do(request)
	default:
		panic("unknown request fixture")
	}
	if err != nil {
		panic(err)
	}
	defer response.Body.Close()
	fmt.Printf("%s\t%s\t%s\t%d", method, body, flow, response.StatusCode)
	for len(hops) > 0 {
		fmt.Printf("\t%s", <-hops)
	}
	fmt.Println()
}

func field(value string) string {
	if value == "" {
		return "-"
	}
	return value
}
