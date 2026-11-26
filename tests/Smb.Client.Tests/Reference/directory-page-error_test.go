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
	"reflect"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

type pageNames []byte

func (p pageNames) Encode(out []byte) { copy(out, p) }
func (p pageNames) Size() int         { return len(p) }

func directoryPage(names ...string) pageNames {
	var page pageNames
	for i, name := range names {
		nameBytes := utf16le.EncodeStringToBytes(name)
		record := make([]byte, (64+len(nameBytes)+7)&^7)
		if i+1 < len(names) {
			binary.LittleEndian.PutUint32(record, uint32(len(record)))
		}
		binary.LittleEndian.PutUint32(record[60:], uint32(len(nameBytes)))
		copy(record[64:], nameBytes)
		page = append(page, record...)
	}
	return page
}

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
		page := directoryPage("b", "a")
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: page})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		recovery := directoryPage("c", "d")
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: recovery})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
		reply(peer, receive(peer, w.SMB2_CLOSE), 1, 0, &w.CloseResponse{
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		open(2)
		for _, p := range []pageNames{directoryPage(".", ".."), directoryPage("𐀀", ".hidden"), directoryPage("\uE000", "a")} {
			reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: p})
		}
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
		closeRequest := receive(peer, w.SMB2_CLOSE)
		cancel()
		<-listed
		reply(peer, closeRequest, 1, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
		for _, id := range []byte{3, 6} {
			open(id)
			reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, 0, &w.QueryDirectoryResponse{Output: directoryPage("z.txt", "é.txt")})
			reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 16, erref.STATUS_ACCESS_DENIED, &w.ErrorResponse{})
			reply(peer, receive(peer, w.SMB2_CLOSE), 1, erref.STATUS_INVALID_HANDLE, &w.ErrorResponse{})
		}
		open(4) // Stat checks that listing is a directory.
		reply(peer, receive(peer, w.SMB2_CLOSE), 1, 0, &w.CloseResponse{
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
		open(5)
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
	var names []string
	for _, st := range all {
		names = append(names, st.Name())
	}
	if err != nil || !reflect.DeepEqual(names, []string{".hidden", "a", "\uE000", "𐀀"}) {
		t.Fatalf("ReadDir with canceled CLOSE = %v, %v", names, err)
	}
	all, err = share.ReadDir("listing")
	if all != nil || !errors.As(err, &path) || path.Op != "readdir" || path.Path != "listing" || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("ReadDir with failed query and CLOSE = %v, %v; want nil and a readdir permission error", all, err)
	}
	rooted, err := fs.ReadDir(share.DirFS("listing"), ".")
	if rooted != nil || !errors.As(err, &path) || path.Op != "readdir" || path.Path != "listing" || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("fs.ReadDir with failed query and CLOSE = %v, %v; want nil and a readdir permission error", rooted, err)
	}
	matches, err := share.WithContext(globCtx).Glob("listing\\*")
	close(globbed)
	if err != nil || len(matches) != 2 || matches[0] != "listing\\a" || matches[1] != "listing\\b" {
		t.Fatalf("Glob with canceled CLOSE = %v, %v", matches, err)
	}
	<-done
}

func TestCancelPendingDirectoryQuery(t *testing.T) {
	for _, op := range []string{"ReadDir", "Glob"} {
		t.Run(op, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			until := time.Now().Add(5 * time.Second)
			check(client.SetDeadline(until))
			check(peer.SetDeadline(until))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			finished := make(chan error, 1)
			go func() {
				d := smb.Dialer{Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210}, Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
				session, err := d.Dial(client)
				check(err)
				share, err := session.Mount("fixture")
				check(err)
				if op == "Glob" {
					_, err = share.WithContext(ctx).Glob(`entries\*`)
				} else {
					_, err = share.WithContext(ctx).ReadDir("entries")
				}
				result <- err
				_, err = share.Stat("control")
				finished <- err
			}()

			handshake(peer)
			now := &w.Filetime{}
			open := func(id byte) {
				reply(peer, receive(peer, w.SMB2_CREATE), 16, 0, &w.CreateResponse{
					FileId: &w.FileId{Persistent: [8]byte{id}}, FileAttributes: w.FILE_ATTRIBUTE_DIRECTORY,
					CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
				})
			}
			closeHandle := func() {
				reply(peer, receive(peer, w.SMB2_CLOSE), 1, 0, &w.CloseResponse{
					CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
				})
			}
			if op == "Glob" {
				open(1)
				closeHandle()
			}
			open(2)
			query := receive(peer, w.SMB2_QUERY_DIRECTORY)
			cancel()
			select {
			case err := <-result:
				var path *os.PathError
				var cause *smb.ContextError
				if !errors.As(err, &path) || path.Op != "readdir" || path.Path != "entries" ||
					!errors.As(err, &cause) || cause.Err != context.Canceled {
					t.Fatalf("canceled %s: %v", op, err)
				}
			case <-time.After(time.Until(until)):
				t.Fatal("pending directory query did not return on cancellation")
			}
			reply(peer, query, 16, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
			// The next request belongs to the live share's stat.
			open(3)
			closeHandle()
			check(<-finished)
		})
	}
}
