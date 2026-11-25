// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestFileSystemInfo(t *testing.T) {
	fixture, err := os.ReadFile("file-system-info.tsv")
	check(err)
	var rows [][]string
	var payloads [][]byte
	for _, line := range strings.Split(strings.TrimSpace(string(fixture)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		row := strings.Fields(line)
		payload, err := hex.DecodeString(row[1])
		check(err)
		rows = append(rows, row)
		payloads = append(payloads, payload)
	}

	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(peer.SetDeadline(deadline))
	go serveFileSystemInfo(peer, payloads)

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	for _, row := range rows {
		want := strings.Join(row[2:], " ")
		byPath, err := share.Statfs("directory")
		check(err)
		checkFileSystemInfo(t, "share "+row[0], byPath, want)

		file, err := share.Open("remote.bin")
		check(err)
		byHandle, err := file.Statfs()
		check(err)
		checkFileSystemInfo(t, "open file "+row[0], byHandle, want)
		check(file.Close())
	}
	check(share.Umount())
	check(session.Logoff())
}

func checkFileSystemInfo(t *testing.T, operation string, info smb.FileFsInfo, want string) {
	t.Helper()
	actual := fmt.Sprint(info.BlockSize(), info.FragmentSize(), info.TotalBlockCount(),
		info.FreeBlockCount(), info.AvailableBlockCount())
	if actual != want {
		t.Fatalf("%s statfs returned %s, want %s", operation, actual, want)
	}
}

func serveFileSystemInfo(peer net.Conn, payloads [][]byte) {
	handshake(peer)
	for _, payload := range payloads {
		for i := 0; i < 2; i++ {
			id := serveOpen(peer)
			packet := receive(peer, w.SMB2_QUERY_INFO)
			query := w.QueryInfoRequestDecoder(packet.Data())
			if query.IsInvalid() || query.InfoType() != w.SMB2_0_INFO_FILESYSTEM ||
				query.FileInfoClass() != w.FileFsFullSizeInformation || query.OutputBufferLength() != 32 ||
				*query.FileId().Decode() != *id {
				panic("expected a 32-byte FILE_FS_FULL_SIZE_INFORMATION query for the open handle")
			}
			reply(peer, packet, 1, 0, &w.QueryInfoResponse{Output: fileSystemInfoPayload(payload)})
			serveCloseHandle(peer, id, 0)
		}
	}
	reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	reply(peer, receive(peer, w.SMB2_LOGOFF), 1, 0, &w.LogoffResponse{})
}

type fileSystemInfoPayload []byte

func (p fileSystemInfoPayload) Size() int         { return len(p) }
func (p fileSystemInfoPayload) Encode(dst []byte) { copy(dst, p) }
