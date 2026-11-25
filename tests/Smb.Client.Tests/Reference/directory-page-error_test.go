// Run alongside generate-read-file.go inside a disposable go-smb2 v1.1.0 module.
package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

type pageNames []byte

func (p pageNames) Encode(out []byte) { copy(out, p) }
func (p pageNames) Size() int         { return len(p) }

func TestDirectoryRetainsPageAfterError(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	until := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(until))
	check(peer.SetDeadline(until))
	done := make(chan struct{})
	go func() {
		defer close(done)
		handshake(peer)
		now := &w.Filetime{}
		reply(peer, receive(peer, w.SMB2_CREATE), 16, 0, &w.CreateResponse{
			FileId: &w.FileId{Persistent: [8]byte{1}}, FileAttributes: w.FILE_ATTRIBUTE_DIRECTORY,
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		// Two 72-byte directory records, each with one UTF-16 code unit.
		page := make(pageNames, 144)
		binary.LittleEndian.PutUint32(page, 72)
		for i, name := range []byte{'a', 'b'} {
			offset := i * 72
			binary.LittleEndian.PutUint32(page[offset+60:], 2)
			page[offset+64] = name
		}
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: page})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
	}()
	dialer := smb.Dialer{Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210}, Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	directory, err := share.Open("listing")
	check(err)
	got, err := directory.Readdirnames(3)
	var path *os.PathError
	if got != nil || !errors.As(err, &path) || path.Op != "readdir" || path.Path != "listing" || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("first listing %v, error %v", got, err)
	}
	for _, name := range []string{"a", "b"} {
		got, err = directory.Readdirnames(1)
		if err != nil || len(got) != 1 || got[0] != name {
			t.Fatalf("cached read %v, %v; want %s", got, err, name)
		}
	}
	got, err = directory.Readdirnames(1)
	if !errors.Is(err, io.EOF) || got != nil {
		t.Fatalf("final read %v, %v", got, err)
	}
	<-done
}
