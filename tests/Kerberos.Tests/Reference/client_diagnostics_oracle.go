// Command client_diagnostics_oracle writes Client.Print and Diagnostics results from pinned gokrb5.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"golang.org/x/net/dns/dnsmessage"
)

const realm = "SMB.TEST"
const secret = "synthetic-diagnostics-password"

var printHeadings = []string{"Credentials:\n", "TGT Sessions:\n", "Service ticket cache:\n", "Settings:\n", "Krb5 config:\n", "Keytab:\n"}

func main() {
	time.Local = time.UTC
	reference := os.Args[1]
	destination := reference
	if len(os.Args) > 2 {
		destination = os.Args[2]
	}
	configPath := filepath.Join(reference, "client-diagnostics.conf")
	cfg, err := config.Load(configPath)
	must(err)

	passwordClient := client.NewWithPassword("fixture/É<&>😀", realm, secret, cfg, client.DisablePAFXFAST(true))
	var output bytes.Buffer
	passwordClient.Print(&output)
	write(destination, "print-password", normalizeSessionID(&output, passwordClient))
	output.Reset()
	err = passwordClient.Diagnostics(&output)
	write(destination, "diagnostics-no-endpoints-error", []byte(err.Error()))
	noEndpoints := recordingWriter{failedWrite: 3}
	if writeErr := passwordClient.Diagnostics(&noEndpoints); writeErr == nil || writeErr.Error() != err.Error() {
		panic("failed write changed diagnostics errors")
	}
	noEndpoints.check("Diagnostics without endpoints", output.Bytes(), printHeadings)
	passwordClient.Destroy()

	kt := keytab.New()
	timestamp := time.Date(2026, 11, 25, 9, 8, 7, 123456700, time.FixedZone("fixture", -210*60))
	must(kt.AddEntry("different/principal", realm, secret, timestamp, 2, 17))
	must(kt.AddEntry("different/principal", realm, secret, timestamp, 3, 18))
	must(kt.AddEntry("alice", "OTHER.TEST", secret, timestamp, 4, 20))
	keytabClient := client.NewWithKeytab("fixture/É<&>😀", realm, kt, cfg, client.AssumePreAuthentication(true))
	output.Reset()
	keytabClient.Print(&output)
	write(destination, "print-keytab", normalizeSessionID(&output, keytabClient))
	keytabClient.Destroy()

	var cache credentials.CCache
	must(cache.Unmarshal(readHex(reference, "ccache.hex")))
	fileClient, err := client.NewFromCCache(&cache, cfg)
	must(err)
	output.Reset()
	must(fileClient.Diagnostics(&output))
	write(destination, "diagnostics-file", output.Bytes())
	printReport, _, found := bytes.Cut(output.Bytes(), []byte("UDP KDCs: "))
	if !found {
		panic("missing UDP KDC section")
	}
	print := recordingWriter{failedWrite: 3}
	fileClient.Print(&print)
	print.check("Print", printReport, printHeadings)
	diagnostics := recordingWriter{failedWrite: 7}
	must(fileClient.Diagnostics(&diagnostics))
	diagnostics.check("Diagnostics", output.Bytes(), append(printHeadings, "UDP KDCs: ", "TCP KDCs: "))
	fileClient.Destroy()
	write(destination, "print-session", printedSession(cfg))

	identity := new(credentials.Credentials)
	times, err := os.ReadFile(filepath.Join(reference, "credential-times.txt"))
	must(err)
	firstField, _, _ := bytes.Cut(times, []byte{'\t'})
	gob, err := hex.DecodeString(string(firstField))
	must(err)
	must(identity.Unmarshal(gob))
	identity.SetDisplayName("Seeded identity <&> 😀")
	identity.WithKeytab(kt)
	cfg.LibDefaults.DNSLookupKDC = true
	var queries int32
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		caller, fixture := net.Pipe()
		go replyToDNS(fixture, &queries)
		return caller, nil
	}}
	seededClient := client.NewWithKeytab("alice", realm, kt, cfg,
		client.DisablePAFXFAST(true), client.AssumePreAuthentication(true))
	seededClient.Credentials = identity
	output.Reset()
	err = seededClient.Diagnostics(&output)
	write(destination, "diagnostics-keytab", output.Bytes())
	write(destination, "diagnostics-keytab-error", []byte(err.Error()))
	if atomic.LoadInt32(&queries) != 2 {
		panic("expected exactly two UDP service queries")
	}
	seededClient.Destroy()
}

type recordingWriter struct {
	failedWrite int
	attempts    []string
	written     bytes.Buffer
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	if len(w.attempts) == 8 || len(p) > 8192 {
		panic("unexpected diagnostic write")
	}
	w.attempts = append(w.attempts, string(p))
	if len(w.attempts) == w.failedWrite {
		return 0, io.ErrShortWrite
	}
	return w.written.Write(p)
}

func (w *recordingWriter) check(name string, report []byte, headings []string) {
	if len(w.attempts) != len(headings) {
		panic(fmt.Sprintf("%s made %d writes, expected %d", name, len(w.attempts), len(headings)))
	}
	var expected strings.Builder
	for i, section := range w.attempts {
		if !strings.HasPrefix(section, headings[i]) || !strings.HasSuffix(section, "\n") || !bytes.HasPrefix(report, []byte(section)) {
			panic(fmt.Sprintf("%s changed the boundary or contents of write %d", name, i+1))
		}
		report = report[len(section):]
		if i+1 != w.failedWrite {
			expected.WriteString(section)
		}
	}
	if len(report) != 0 || w.written.String() != expected.String() {
		panic("remaining diagnostic output differed")
	}
	fmt.Printf("%s made %d writes and preserved %d bytes after write %d failed\n", name, len(w.attempts), w.written.Len(), w.failedWrite)
}

func normalizeSessionID(output *bytes.Buffer, cl *client.Client) []byte {
	return bytes.Replace(output.Bytes(), []byte(cl.Credentials.SessionID()), []byte("fixture-session-id"), 1)
}

func printedSession(cfg *config.Config) []byte {
	kdc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(err)
	defer kdc.Close()
	must(kdc.SetDeadline(time.Now().Add(5 * time.Second)))
	go replyToAS(kdc)
	fixture := *cfg
	fixture.LibDefaults.Clockskew = 60 * 365 * 24 * time.Hour
	fixture.Realms = []config.Realm{{Realm: realm, KDC: []string{kdc.LocalAddr().String()}}}
	cl := client.NewWithPassword("fixture", realm, secret, &fixture)
	defer cl.Destroy()
	must(cl.Login())
	var output bytes.Buffer
	cl.Print(&output)
	_, after, found := bytes.Cut(output.Bytes(), []byte("\nTGT Sessions:\n"))
	if !found {
		panic("missing TGT sessions section")
	}
	sessions, _, found := bytes.Cut(after, []byte("\nService ticket cache:\n"))
	if !found {
		panic("missing service cache section")
	}
	return sessions
}

func replyToAS(kdc net.PacketConn) {
	request := make([]byte, 4096)
	length, address, err := kdc.ReadFrom(request)
	must(err)
	var as messages.ASReq
	must(as.Unmarshal(request[:length]))
	body := as.ReqBody
	key, _, err := crypto.GetKeyFromPassword(secret, body.CName, body.Realm, 17, nil)
	must(err)
	now := time.Date(2026, 11, 25, 9, 8, 7, 0, time.UTC)
	part := messages.EncKDCRepPart{
		Key: types.EncryptionKey{KeyType: 17, KeyValue: make([]byte, 16)}, Nonce: body.Nonce,
		Flags: types.NewKrbFlags(), AuthTime: now, EndTime: now.Add(time.Hour), RenewTill: now.Add(3 * time.Hour),
		KeyExpiration: now.Add(5 * time.Minute), SRealm: body.Realm, SName: body.SName,
	}
	encodedPart, err := part.Marshal()
	must(err)
	encrypted, err := crypto.GetEncryptedData(encodedPart, key, 3, 1)
	must(err)
	reply := messages.ASRep{KDCRepFields: messages.KDCRepFields{
		PVNO: 5, MsgType: 11, CName: body.CName, CRealm: body.Realm, EncPart: encrypted,
		Ticket: messages.Ticket{TktVNO: 5, Realm: body.Realm, SName: body.SName,
			EncPart: types.EncryptedData{EType: 17, KVNO: 1, Cipher: []byte{1, 2, 3}}},
	}}
	encoded, err := reply.Marshal()
	must(err)
	_, err = kdc.WriteTo(encoded, address)
	must(err)
}

// A pipe is a stream, so the Go resolver wraps DNS messages in a two-byte length.
func replyToDNS(conn net.Conn, queries *int32) {
	defer conn.Close()
	var prefix [2]byte
	_, err := io.ReadFull(conn, prefix[:])
	must(err)
	request := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	_, err = io.ReadFull(conn, request)
	must(err)
	var query dnsmessage.Message
	must(query.Unpack(request))
	question := query.Questions[0]
	if question.Name.String() != "_kerberos._udp.SMB.TEST." || question.Type != dnsmessage.TypeSRV {
		panic(fmt.Sprintf("unexpected DNS question: %v", question))
	}
	queryIndex := atomic.AddInt32(queries, 1)
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions}
	count := 10
	if queryIndex == 2 {
		count = 2
	}
	for i := count; i >= 1; i-- {
		response.Answers = append(response.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET},
			Body: &dnsmessage.SRVResource{
				Priority: uint16(i), Port: uint16(8800 + i),
				Target: dnsmessage.MustNewName(fmt.Sprintf("lookup-%d-kdc-%d.fixture.", queryIndex, i)),
			},
		})
	}
	reply, err := response.Pack()
	must(err)
	binary.BigEndian.PutUint16(prefix[:], uint16(len(reply)))
	_, err = conn.Write(append(prefix[:], reply...))
	must(err)
}

func readHex(reference, name string) []byte {
	encoded, err := os.ReadFile(filepath.Join(reference, name))
	must(err)
	decoded, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	must(err)
	return decoded
}

func write(destination, name string, content []byte) {
	must(os.WriteFile(filepath.Join(destination, "client-"+name+".txt"), content, 0644))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
