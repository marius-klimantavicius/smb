// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"encoding/csv"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

func TestSymlinkTargets(t *testing.T) {
	fixture, err := os.Open("symlink-targets.tsv")
	check(err)
	defer fixture.Close()
	reader := csv.NewReader(fixture)
	reader.Comma = '\t'
	reader.Comment = '#'
	reader.FieldsPerRecord = 4
	rows, err := reader.ReadAll()
	check(err)

	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	deadline := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(deadline))
	check(peer.SetDeadline(deadline))
	go serveSymlinkTargets(peer, rows)

	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	for _, row := range rows {
		if err := share.Symlink(row[0], "link"); err != nil {
			t.Fatalf("Symlink(%q): %v", row[0], err)
		}
	}
	if err := share.Symlink("C:", "link"); err != os.ErrInvalid {
		t.Fatalf("Symlink(%q) returned %v, want os.ErrInvalid", "C:", err)
	}
	check(share.Umount())
	check(session.Logoff())
}

func serveSymlinkTargets(peer net.Conn, rows [][]string) {
	handshake(peer)
	now := &w.Filetime{}
	id := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	for _, row := range rows {
		packet := receive(peer, w.SMB2_CREATE)
		create := w.CreateRequestDecoder(packet.Data())
		if create.IsInvalid() || create.DesiredAccess() != w.FILE_WRITE_ATTRIBUTES|w.DELETE ||
			create.FileAttributes() != w.FILE_ATTRIBUTE_REPARSE_POINT || create.ShareAccess() != w.FILE_SHARE_READ|w.FILE_SHARE_WRITE ||
			create.CreateDisposition() != w.FILE_CREATE || create.CreateOptions() != w.FILE_OPEN_REPARSE_POINT {
			panic(fmt.Sprintf("unexpected symlink CREATE for target %q", row[0]))
		}
		nameOffset := int(create.NameOffset())
		if utf16le.DecodeToString(packet[nameOffset:nameOffset+int(create.NameLength())]) != "link" {
			panic("expected a symlink CREATE for link")
		}
		reply(peer, packet, 1, 0, &w.CreateResponse{
			FileId: id, CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			FileAttributes: w.FILE_ATTRIBUTE_REPARSE_POINT,
		})

		packet = receive(peer, w.SMB2_IOCTL)
		ioctl := w.IoctlRequestDecoder(packet.Data())
		if ioctl.IsInvalid() || ioctl.CtlCode() != w.FSCTL_SET_REPARSE_POINT ||
			ioctl.Flags() != w.SMB2_0_IOCTL_IS_FSCTL || *ioctl.FileId().Decode() != *id ||
			ioctl.MaxInputResponse() != 0 || ioctl.OutputCount() != 0 || ioctl.MaxOutputResponse() != 0 {
			panic(fmt.Sprintf("unexpected symlink IOCTL for target %q", row[0]))
		}
		offset := int(ioctl.InputOffset())
		record := w.SymbolicLinkReparseDataBufferDecoder(packet[offset : offset+int(ioctl.InputCount())])
		if record.IsInvalid() || int(record.ReparseDataLength()) != len(record)-8 {
			panic(fmt.Sprintf("invalid symlink reparse record for target %q", row[0]))
		}
		if record.SubstituteName() != row[1] || record.PrintName() != row[2] ||
			strconv.FormatUint(uint64(record.Flags()), 10) != row[3] {
			panic(fmt.Sprintf("target %q encoded substitute %q, print name %q, and flags %d. Expected %q, %q, and %s",
				row[0], record.SubstituteName(), record.PrintName(), record.Flags(), row[1], row[2], row[3]))
		}
		reply(peer, packet, 1, 0, &w.IoctlResponse{CtlCode: ioctl.CtlCode(), FileId: id, Flags: ioctl.Flags()})
		serveCloseHandle(peer, id, 0)
	}
	reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	reply(peer, receive(peer, w.SMB2_LOGOFF), 1, 0, &w.LogoffResponse{})
}
