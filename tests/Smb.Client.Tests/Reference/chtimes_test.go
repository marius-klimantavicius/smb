// Run alongside generate-read-file.go, file-close_test.go and file-times.tsv in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestChtimesWire(t *testing.T) {
	vectors, err := os.ReadFile("file-times.tsv")
	check(err)
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	until := time.Now().Add(10 * time.Second)
	check(client.SetDeadline(until))
	check(peer.SetDeadline(until))
	go handshake(peer)
	dialer := smb.Dialer{
		MaxCreditBalance: 1,
		Negotiator:       smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator:        &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"},
	}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)

	for _, row := range strings.Split(string(vectors), "\n") {
		fields := strings.Split(row, "\t")
		if fields[0] != "write" {
			continue
		}
		t.Run(fields[1], func(t *testing.T) {
			access, modification := chtimesInstant(fields[2]), chtimesInstant(fields[3])
			if fields[1] == "date-time-offset" {
				modification = time.Date(2500, 1, 2, 3, 4, 5, 123456700, time.FixedZone("UTC-7", -7*3600))
			}
			done := make(chan error, 1)
			go func() { done <- share.Chtimes(file, access, modification) }()
			fileID := serveOpen(peer)
			packet := receive(peer, w.SMB2_SET_INFO)
			request := w.SetInfoRequestDecoder(packet.Data())
			if request.IsInvalid() || request.InfoType() != w.SMB2_0_INFO_FILE ||
				request.FileInfoClass() != w.FileBasicInformation || request.BufferOffset() != 96 ||
				request.BufferLength() != 40 || request.AdditionalInformation() != 0 || *request.FileId().Decode() != *fileID {
				t.Error("unexpected SET_INFO request")
			} else {
				want, err := hex.DecodeString(fields[4])
				check(err)
				got := packet[request.BufferOffset():]
				if !bytes.Equal(got, want) {
					t.Errorf("FILE_BASIC_INFORMATION = %x, want %x", []byte(got), want)
				}
			}
			reply(peer, packet, 1, 0, &w.SetInfoResponse{})
			serveCloseHandle(peer, fileID, 0)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func chtimesInstant(field string) time.Time {
	ns, err := strconv.ParseInt(field, 10, 64)
	check(err)
	// Preserve Go's zero time as an actual API input, distinct from the Unix epoch.
	if ns == (time.Time{}).UnixNano() {
		return time.Time{}
	}
	return time.Unix(0, ns)
}
