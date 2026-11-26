// Run alongside generate-read-file.go inside a disposable go-smb2 v1.1.0 module.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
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

func TestDirectoryPageErrorsAndClose(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	until := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(until))
	check(peer.SetDeadline(until))
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listed := make(chan struct{})
	globCtx, cancelGlob := context.WithCancel(context.Background())
	defer cancelGlob()
	globbed := make(chan struct{})
	go func() {
		defer close(done)
		handshake(peer)
		now := &w.Filetime{}
		open := func(id byte) {
			reply(peer, receive(peer, w.SMB2_CREATE), 16, 0, &w.CreateResponse{
				FileId: &w.FileId{Persistent: [8]byte{id}}, FileAttributes: w.FILE_ATTRIBUTE_DIRECTORY,
				CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
		}
		open(1)
		// Two 72-byte directory records, each with one UTF-16 code unit.
		page := make(pageNames, 144)
		binary.LittleEndian.PutUint32(page, 72)
		for i, name := range []byte{'b', 'a'} {
			offset := i * 72
			binary.LittleEndian.PutUint32(page[offset+60:], 2)
			page[offset+64] = name
		}
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: page})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		recovery := append(pageNames(nil), page...)
		recovery[64], recovery[72+64] = 'c', 'd'
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: recovery})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
		reply(peer, receive(peer, w.SMB2_CLOSE), 1, 0, &w.CloseResponse{
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		open(2)
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: page})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
		closeRequest := receive(peer, w.SMB2_CLOSE)
		cancel()
		<-listed
		reply(peer, closeRequest, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		open(3) // Stat checks that listing is a directory.
		reply(peer, receive(peer, w.SMB2_CLOSE), 1, 0, &w.CloseResponse{
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		open(4)
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: page})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
		closeRequest = receive(peer, w.SMB2_CLOSE)
		cancelGlob()
		<-globbed
		reply(peer, closeRequest, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
	}()
	dialer := smb.Dialer{Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210}, Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	file, err := share.DirFS("listing").Open(".")
	check(err)
	directory := file.(interface {
		fs.ReadDirFile
		Readdirnames(int) ([]string, error)
	})
	got, err := directory.Readdirnames(3)
	var path *os.PathError
	if got != nil || !errors.As(err, &path) || path.Op != "readdir" || path.Path != "listing" || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("first listing %v, error %v", got, err)
	}
	entries, err := directory.ReadDir(1)
	if err != nil || len(entries) != 1 || entries[0].Name() != "b" {
		t.Fatalf("cached ReadDir = %v, %v; want b", entries, err)
	}
	got, err = directory.Readdirnames(2)
	if err != nil || len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Fatalf("retried Readdirnames = %v, %v; want a and c", got, err)
	}
	got, err = directory.Readdirnames(1)
	if err != nil || len(got) != 1 || got[0] != "d" {
		t.Fatalf("cached Readdirnames = %v, %v; want d", got, err)
	}
	got, err = directory.Readdirnames(1)
	if !errors.Is(err, io.EOF) || got != nil {
		t.Fatalf("final read %v, %v", got, err)
	}
	check(directory.Close())
	all, err := share.WithContext(ctx).ReadDir("listing")
	close(listed)
	if err != nil || len(all) != 2 || all[0].Name() != "a" || all[1].Name() != "b" {
		t.Fatalf("ReadDir with canceled CLOSE = %v, %v", all, err)
	}
	matches, err := share.WithContext(globCtx).Glob("listing\\*")
	close(globbed)
	if err != nil || len(matches) != 2 || matches[0] != "listing\\a" || matches[1] != "listing\\b" {
		t.Fatalf("Glob with canceled CLOSE = %v, %v", matches, err)
	}
	<-done
}
