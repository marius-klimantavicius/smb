// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

type openFlagCase struct {
	names        string
	access       string // FileAccess for the managed FileMode overload
	flags        int
	perm         os.FileMode
	createStatus erref.NtStatus
	queryStatus  erref.NtStatus
	shortInfo    bool
}

func openFlagCases() []openFlagCase {
	flags := []struct {
		name string
		flag int
	}{
		{"WriteOnly", os.O_WRONLY}, {"ReadWrite", os.O_RDWR}, {"Create", os.O_CREATE},
		{"Exclusive", os.O_EXCL}, {"Truncate", os.O_TRUNC}, {"Append", os.O_APPEND}, {"Sync", os.O_SYNC},
	}
	var cases []openFlagCase
	for mask := 0; mask < (1 << uint(len(flags))); mask++ {
		var c openFlagCase
		var names []string
		for bit, flag := range flags {
			if mask&(1<<uint(bit)) != 0 {
				names = append(names, flag.name)
				c.flags |= flag.flag
			}
		}
		if len(names) == 0 {
			names = append(names, "ReadOnly")
		}
		c.names = strings.Join(names, ",")
		for _, perm := range []os.FileMode{0466, 0200} {
			c.perm = perm
			cases = append(cases, c)
		}
	}
	for _, mode := range []struct {
		name string
		flag int
	}{
		{"Open", 0}, {"CreateNew", os.O_CREATE | os.O_EXCL}, {"Create", os.O_CREATE | os.O_TRUNC},
		{"OpenOrCreate", os.O_CREATE}, {"Append", os.O_CREATE | os.O_APPEND}, {"Truncate", os.O_TRUNC},
	} {
		for _, access := range []struct {
			name string
			flag int
		}{{"Read", os.O_RDONLY}, {"Write", os.O_WRONLY}, {"ReadWrite", os.O_RDWR}} {
			for _, perm := range []os.FileMode{0466, 0200} {
				cases = append(cases, openFlagCase{names: mode.name, access: access.name, flags: mode.flag | access.flag, perm: perm})
			}
		}
	}
	return append(cases,
		openFlagCase{names: "CreateAsync", perm: 0666},
		openFlagCase{names: "OpenAsync"},
		openFlagCase{names: "Append", flags: os.O_APPEND, queryStatus: erref.STATUS_ACCESS_DENIED},
		openFlagCase{names: "ReadWrite,Append", flags: os.O_RDWR | os.O_APPEND, shortInfo: true},
		openFlagCase{names: "ReadOnly", flags: os.O_RDONLY, createStatus: erref.STATUS_OBJECT_NAME_NOT_FOUND},
		openFlagCase{names: "Append,Create,Exclusive", flags: os.O_APPEND | os.O_CREATE | os.O_EXCL, createStatus: erref.STATUS_OBJECT_NAME_COLLISION},
		openFlagCase{names: "Append,Truncate", flags: os.O_APPEND | os.O_TRUNC, createStatus: erref.STATUS_ACCESS_DENIED},
	)
}

func TestOpenFlags(t *testing.T) {
	consumer := os.Getenv("SMB_OPEN_FLAGS_CONSUMER")
	if consumer == "" {
		t.Fatal("set SMB_OPEN_FLAGS_CONSUMER to the managed consumer DLL")
	}
	cases := openFlagCases()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer listener.Close()

	traces := make(chan [][]byte, 2)
	go func() {
		for i := 0; i < 2; i++ {
			peer, err := listener.Accept()
			check(err)
			check(peer.SetDeadline(time.Now().Add(20 * time.Second)))
			traces <- serveOpenFlags(peer, cases)
			peer.Close()
		}
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(20 * time.Second)))
	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(conn)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	var input, expected strings.Builder
	for _, c := range cases {
		fmt.Fprintf(&input, "%s\t%d\t%s\n", c.names, c.perm, c.access)
		var file *smb.File
		var err error
		switch c.names {
		case "CreateAsync":
			file, err = share.Create("./dir/file")
		case "OpenAsync":
			file, err = share.Open("./dir/file")
		default:
			file, err = share.OpenFile("./dir/file", c.flags, c.perm)
		}
		if c.createStatus != 0 {
			path, ok := err.(*os.PathError)
			if file != nil || !ok {
				t.Fatalf("OpenFile(%s) = %v, %v", c.names, file, err)
			}
			fmt.Fprintf(&expected, "%s\t%s\t%s\n", path.Op, path.Path, path.Err)
			continue
		}
		check(err)
		position, err := file.Seek(0, io.SeekCurrent)
		check(err)
		fmt.Fprintf(&expected, "%s\t%d\n", file.Name(), position)
		check(file.Close())
	}
	check(share.Umount())
	check(session.Logoff())
	want := <-traces
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "dotnet", consumer, fmt.Sprint(listener.Addr().(*net.TCPAddr).Port))
	cmd.Stdin = strings.NewReader(input.String())
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("managed consumer: %v", err)
	}
	got := <-traces
	wantResults := strings.Split(strings.TrimSpace(expected.String()), "\n")
	gotResults := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(out), "\r\n", "\n")), "\n")
	if len(gotResults) != len(cases) {
		t.Fatalf("managed consumer returned %d results for %d cases", len(gotResults), len(cases))
	}
	for i, c := range cases {
		if !bytes.Equal(got[i], want[i]) || gotResults[i] != wantResults[i] {
			t.Fatalf("case %d (%s, %#o)\nGo CREATE %x, result %q\nmanaged CREATE %x, result %q",
				i, c.names, c.perm, want[i], wantResults[i], got[i], gotResults[i])
		}
	}
	t.Logf("compared CREATE bodies, request order and open results for %d cases", len(cases))
}

func serveOpenFlags(peer net.Conn, cases []openFlagCase) [][]byte {
	handshake(peer)
	now := &w.Filetime{}
	var trace [][]byte
	for i, c := range cases {
		packet := receive(peer, w.SMB2_CREATE)
		trace = append(trace, packet.Data())
		if c.createStatus != 0 {
			reply(peer, packet, 1, c.createStatus, &w.ErrorResponse{})
			continue
		}
		id := &w.FileId{Persistent: [8]byte{1}}
		binary.LittleEndian.PutUint64(id.Volatile[:], uint64(i+1))
		reply(peer, packet, 1, 0, &w.CreateResponse{EndofFile: 9, FileId: id,
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now})
		if c.flags&os.O_APPEND != 0 {
			packet = receive(peer, w.SMB2_QUERY_INFO)
			query := w.QueryInfoRequestDecoder(packet.Data())
			if query.IsInvalid() || *query.FileId().Decode() != *id || query.InfoType() != w.SMB2_0_INFO_FILE ||
				query.FileInfoClass() != w.FileStandardInformation || query.OutputBufferLength() != 24 {
				panic("unexpected append length query")
			}
			if c.queryStatus != 0 {
				reply(peer, packet, 1, c.queryStatus, &w.ErrorResponse{})
			} else {
				info := make(openLengthInfo, 24)
				binary.LittleEndian.PutUint64(info[8:], 1<<33+uint64(i))
				if c.shortInfo {
					info = info[:23]
				}
				reply(peer, packet, 1, 0, &w.QueryInfoResponse{Output: info})
			}
		}
		serveCloseHandle(peer, id, 0)
	}
	reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	reply(peer, receive(peer, w.SMB2_LOGOFF), 1, 0, &w.LogoffResponse{})
	return trace
}

type openLengthInfo []byte

func (p openLengthInfo) Size() int         { return len(p) }
func (p openLengthInfo) Encode(dst []byte) { copy(dst, p) }
