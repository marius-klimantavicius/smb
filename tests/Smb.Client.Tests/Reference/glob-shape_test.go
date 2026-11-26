// Run alongside generate-read-file.go, file-close_test.go and directory-page-error_test.go.
package main

import (
	"fmt"
	"io/fs"
	"net"
	"reflect"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

func TestGlobResultShape(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	until := time.Now().Add(5 * time.Second)
	check(client.SetDeadline(until))
	check(peer.SetDeadline(until))
	type directory struct {
		path, pattern string
		status        erref.NtStatus
		names         []string
	}
	tests := []struct {
		pattern     string
		directories []directory
		want        []string
	}{
		{pattern: "missing.txt"},
		{"*.txt", []directory{{"docs", "*.txt", erref.STATUS_NO_MORE_FILES, nil}}, nil},
		{"[a].txt", []directory{{"docs", "?.txt", erref.STATUS_NO_MORE_FILES, []string{"b.txt"}}}, nil},
		{"missing*.txt", []directory{{"docs", "missing*.txt", erref.STATUS_NO_SUCH_FILE, nil}}, []string{}},
		{"*/hit.txt", []directory{
			{"docs", "*", erref.STATUS_NO_MORE_FILES, []string{"z-empty", "a-found"}},
			{`docs\a-found`, "hit.txt", erref.STATUS_NO_MORE_FILES, []string{"hit.txt"}},
			{`docs\z-empty`, "hit.txt", erref.STATUS_NO_SUCH_FILE, nil},
		}, []string{}},
		{"missing*/hit.txt", []directory{{"docs", "missing*", erref.STATUS_NO_SUCH_FILE, nil}}, nil},
		{"[a-z].txt", []directory{{"docs", "?.txt", erref.STATUS_NO_MORE_FILES, []string{"b.txt", "a.txt"}}},
			[]string{"a.txt", "b.txt"}},
	}

	peerResult := make(chan interface{}, 1)
	go func() {
		defer func() { peerResult <- recover() }()
		handshake(peer)
		create := func(path string) w.PacketCodec {
			packet := receive(peer, w.SMB2_CREATE)
			request := w.CreateRequestDecoder(packet.Data())
			start, size := int(request.NameOffset()), int(request.NameLength())
			if got := utf16le.DecodeToString(packet[start : start+size]); got != path {
				panic(fmt.Sprintf("CREATE path = %q, want %q", got, path))
			}
			return packet
		}
		now := &w.Filetime{}
		id := &w.FileId{Persistent: [8]byte{1}}
		open := func(path string) {
			reply(peer, create(path), 1, 0, &w.CreateResponse{
				FileId: id, FileAttributes: w.FILE_ATTRIBUTE_DIRECTORY,
				CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
			})
		}
		for i := 0; i < 2; i++ { // Share and DirFS run the same requests.
			for _, test := range tests {
				if len(test.directories) == 0 {
					reply(peer, create(`docs\`+test.pattern), 1, erref.STATUS_OBJECT_NAME_NOT_FOUND, &w.ErrorResponse{})
					continue
				}
				for _, dir := range test.directories {
					open(dir.path) // Stat checks the directory attribute before Open.
					serveCloseHandle(peer, id, 0)
					open(dir.path)
					query := func() w.PacketCodec {
						packet := receive(peer, w.SMB2_QUERY_DIRECTORY)
						request := w.QueryDirectoryRequestDecoder(packet.Data())
						start, size := int(request.FileNameOffset()), int(request.FileNameLength())
						if got := utf16le.DecodeToString(packet[start : start+size]); got != dir.pattern {
							panic(fmt.Sprintf("QUERY_DIRECTORY pattern = %q, want %q", got, dir.pattern))
						}
						return packet
					}
					if len(dir.names) != 0 {
						reply(peer, query(), 1, 0, &w.QueryDirectoryResponse{Output: directoryPage(dir.names...)})
					}
					reply(peer, query(), 1, dir.status, &w.ErrorResponse{})
					serveCloseHandle(peer, id, 0)
				}
			}
		}
		reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	}()
	dialer := smb.Dialer{Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(client)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	root := share.DirFS("docs")
	for _, rooted := range []bool{false, true} {
		for _, test := range tests {
			want := test.want
			var got []string
			if rooted {
				got, err = fs.Glob(root, test.pattern)
			} else {
				got, err = share.Glob(`docs\` + test.pattern)
				if len(want) != 0 {
					want = make([]string, len(test.want))
					for i, name := range test.want {
						want[i] = `docs\` + name
					}
				}
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("rooted=%t Glob(%q) = %#v, %v, want %#v", rooted, test.pattern, got, err, want)
			}
			t.Logf("rooted=%t Glob(%q) = %#v", rooted, test.pattern, got)
		}
	}
	check(share.Umount())
	if err := <-peerResult; err != nil {
		t.Fatalf("peer: %v", err)
	}
}
