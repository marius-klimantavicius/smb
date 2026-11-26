// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

type symlinkPath struct {
	alias, substitute, suffix, basename string
}

func TestSymlinkPathErrors(t *testing.T) {
	consumer := os.Getenv("SMB_SYMLINK_PATH_CONSUMER")
	if consumer == "" {
		t.Fatal("set SMB_SYMLINK_PATH_CONSUMER to the managed consumer DLL")
	}
	links := []symlinkPath{
		{"alias.lnk", "target.txt", "", "target.txt"},
		{"raccourci-é", "données", `\漢😀.txt`, "漢😀.txt"},
	}
	missing := symlinkPath{"missing.lnk", "absent.txt", "", "absent.txt"}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer listener.Close()
	go func() {
		for i := 0; i < 2; i++ {
			peer, err := listener.Accept()
			if err != nil {
				return
			}
			check(peer.SetDeadline(time.Now().Add(10 * time.Second)))
			serveSymlinkPaths(peer, links, missing)
			peer.Close()
		}
	}()

	want := goSymlinkPaths(t, listener.Addr().String(), links, missing)
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	args := []string{consumer, port}
	for _, link := range links {
		args = append(args, link.alias+link.suffix)
	}
	command := exec.CommandContext(ctx, "dotnet", append(args, missing.alias)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("managed consumer: %v\n%s", err, output)
	}
	if got := strings.ReplaceAll(string(output), "\r\n", "\n"); got != want {
		t.Fatalf("public results differ\nGo:\n%s\n.NET:\n%s", want, got)
	}
	t.Logf("Both clients returned:\n%s", want)
}

func goSymlinkPaths(t *testing.T, address string, links []symlinkPath, missing symlinkPath) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", address, 5*time.Second)
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(10 * time.Second)))
	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(conn)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	var output strings.Builder
	stat := func(label string, info os.FileInfo, err error, name string, size int64) {
		t.Helper()
		if err != nil || info == nil || info.Name() != name || info.Size() != size {
			t.Fatalf("%s: want name %q and size %d, got %+v, %v", label, name, size, info, err)
		}
		fmt.Fprintf(&output, "%s\tok\t%s\t%d\n", label, info.Name(), info.Size())
	}
	pathError := func(label, op, name, kind string, err, cause error) {
		t.Helper()
		path, ok := err.(*os.PathError)
		if !ok || path.Op != op || path.Path != name || path.Err != cause {
			t.Fatalf("%s: want %s error for %q with cause %v, got %v", label, op, name, cause, err)
		}
		fmt.Fprintf(&output, "%s\t%s\t%s\t%s\n", label, path.Op, path.Path, kind)
	}
	for _, link := range links {
		alias, resolved := link.alias+link.suffix, link.substitute+link.suffix
		fmt.Fprintln(&output, alias)
		info, err := share.Stat(alias)
		stat("share-stat", info, err, link.basename, 7)
		_, err = share.Stat(alias)
		pathError("share-stat-close", "stat", alias, "denied", err, os.ErrPermission)
		check(share.Truncate(alias, 5))
		fmt.Fprintln(&output, "share-truncate\tok")
		pathError("share-truncate-set", "truncate", alias, "denied", share.Truncate(alias, 5), os.ErrPermission)
		pathError("share-truncate-close", "truncate", alias, "denied", share.Truncate(alias, 5), os.ErrPermission)
		file, err := share.Open(alias)
		check(err)
		if file.Name() != resolved {
			t.Fatalf("handle name: want %q, got %q", resolved, file.Name())
		}
		fmt.Fprintln(&output, "handle-name\t"+file.Name())
		info, err = file.Stat()
		stat("handle-stat", info, err, link.basename, 5)
		_, err = file.Stat()
		pathError("handle-stat-query", "stat", resolved, "denied", err, os.ErrPermission)
		pathError("handle-close", "close", resolved, "denied", file.Close(), os.ErrPermission)
		check(file.Close())
		fmt.Fprintln(&output, "handle-close-retry\tok")
	}
	_, err = share.Stat(missing.alias)
	pathError("missing-stat", "stat", missing.alias, "missing", err, os.ErrNotExist)
	pathError("missing-truncate", "truncate", missing.alias, "missing", share.Truncate(missing.alias, 5), os.ErrNotExist)
	_, err = share.Open(missing.alias)
	pathError("missing-open", "open", missing.alias, "missing", err, os.ErrNotExist)
	check(share.Umount())
	check(session.Logoff())
	return output.String()
}

func serveSymlinkPaths(peer net.Conn, links []symlinkPath, missing symlinkPath) {
	handshake(peer)
	now := &w.Filetime{}
	id := &w.FileId{Persistent: [8]byte{1}}
	receiveCreate := func(name string, access, options uint32) w.PacketCodec {
		packet := receive(peer, w.SMB2_CREATE)
		request := w.CreateRequestDecoder(packet.Data())
		if request.IsInvalid() || packet.TreeId() != 17 || packet.SessionId() != 13 ||
			request.DesiredAccess() != access || request.CreateOptions() != options || request.CreateDisposition() != w.FILE_OPEN {
			panic(fmt.Sprintf("unexpected CREATE fields for %q", name))
		}
		start := int(request.NameOffset())
		if got := utf16le.DecodeToString(packet[start : start+int(request.NameLength())]); got != name {
			panic(fmt.Sprintf("CREATE path: want %q, got %q", name, got))
		}
		return packet
	}
	follow := func(link symlinkPath, access, options uint32) w.PacketCodec {
		packet := receiveCreate(link.alias+link.suffix, access, options)
		reply(peer, packet, 1, erref.STATUS_STOPPED_ON_SYMLINK, symlinkPathErrorReply(link))
		return receiveCreate(link.substitute+link.suffix, access, options)
	}
	open := func(link symlinkPath, access, options uint32, size int64) {
		const fileOpened = 1
		id.Volatile[0]++
		reply(peer, follow(link, access, options), 1, erref.STATUS_SUCCESS, &w.CreateResponse{
			FileId: id, EndofFile: size, AllocationSize: 4096, CreateAction: fileOpened,
			FileAttributes: w.FILE_ATTRIBUTE_ARCHIVE, CreationTime: now, LastAccessTime: now,
			LastWriteTime: now, ChangeTime: now,
		})
	}
	const denied = erref.STATUS_ACCESS_DENIED
	const truncateOptions = w.FILE_NON_DIRECTORY_FILE | w.FILE_SYNCHRONOUS_IO_NONALERT
	for _, link := range links {
		open(link, w.FILE_READ_ATTRIBUTES, 0, 7)
		serveCloseHandle(peer, id, 0)
		open(link, w.FILE_READ_ATTRIBUTES, 0, 7)
		serveCloseHandle(peer, id, denied)
		size := int64(7)
		for _, status := range []struct{ set, close erref.NtStatus }{{0, 0}, {denied, 0}, {0, denied}} {
			open(link, w.FILE_WRITE_DATA, truncateOptions, size)
			packet := receive(peer, w.SMB2_SET_INFO)
			set := w.SetInfoRequestDecoder(packet.Data())
			if set.IsInvalid() || set.InfoType() != w.SMB2_0_INFO_FILE ||
				set.FileInfoClass() != w.FileEndOfFileInformation || *set.FileId().Decode() != *id ||
				set.BufferLength() != 8 || binary.LittleEndian.Uint64(packet[set.BufferOffset():]) != 5 {
				panic("expected FILE_END_OF_FILE_INFORMATION for the resolved handle with size 5")
			}
			if status.set == 0 {
				size = 5
				reply(peer, packet, 1, 0, &w.SetInfoResponse{})
			} else {
				reply(peer, packet, 1, status.set, &w.ErrorResponse{})
			}
			serveCloseHandle(peer, id, status.close)
		}

		open(link, w.GENERIC_READ, w.FILE_SYNCHRONOUS_IO_NONALERT, size)
		for _, status := range []erref.NtStatus{0, denied} {
			packet := receive(peer, w.SMB2_QUERY_INFO)
			query := w.QueryInfoRequestDecoder(packet.Data())
			if query.IsInvalid() || query.InfoType() != w.SMB2_0_INFO_FILE ||
				query.FileInfoClass() != w.FileAllInformation || *query.FileId().Decode() != *id {
				panic("expected FILE_ALL_INFORMATION for the resolved handle")
			}
			if status == 0 {
				name := `\` + link.substitute + link.suffix
				all := make(symlinkPathPayload, 100+utf16le.EncodedStringLen(name))
				binary.LittleEndian.PutUint32(all[32:], w.FILE_ATTRIBUTE_ARCHIVE)
				binary.LittleEndian.PutUint64(all[40:], 4096)
				binary.LittleEndian.PutUint64(all[48:], uint64(size))
				binary.LittleEndian.PutUint32(all[56:], 1)
				binary.LittleEndian.PutUint32(all[96:], uint32(utf16le.EncodeString(all[100:], name)))
				reply(peer, packet, 1, 0, &w.QueryInfoResponse{Output: all})
			} else {
				reply(peer, packet, 1, status, &w.ErrorResponse{})
			}
		}
		serveCloseHandle(peer, id, denied, 0)
	}

	for _, request := range []struct{ access, options uint32 }{
		{w.FILE_READ_ATTRIBUTES, 0}, {w.FILE_WRITE_DATA, truncateOptions}, {w.GENERIC_READ, w.FILE_SYNCHRONOUS_IO_NONALERT},
	} {
		reply(peer, follow(missing, request.access, request.options), 1, erref.STATUS_OBJECT_NAME_NOT_FOUND, &w.ErrorResponse{})
	}
	reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	reply(peer, receive(peer, w.SMB2_LOGOFF), 1, 0, &w.LogoffResponse{})
}

func symlinkPathErrorReply(link symlinkPath) *symlinkPathErrorPacket {
	nameLength := utf16le.EncodedStringLen(link.substitute)
	data := make(symlinkPathPayload, 28+2*nameLength)
	le := binary.LittleEndian
	le.PutUint32(data[0:], uint32(len(data)-4)) // SymLinkLength
	le.PutUint32(data[4:], 0x4c4d5953)          // SymLinkErrorTag
	le.PutUint32(data[8:], w.IO_REPARSE_TAG_SYMLINK)
	le.PutUint16(data[12:], uint16(len(data)-16)) // ReparseDataLength
	le.PutUint16(data[14:], uint16(utf16le.EncodedStringLen(link.suffix)))
	le.PutUint16(data[18:], uint16(nameLength))
	le.PutUint16(data[20:], uint16(nameLength))
	le.PutUint16(data[22:], uint16(nameLength))
	le.PutUint32(data[24:], w.SYMLINK_FLAG_RELATIVE)
	utf16le.EncodeString(data[28:], link.substitute)
	utf16le.EncodeString(data[28+nameLength:], link.substitute)
	return &symlinkPathErrorPacket{w.ErrorResponse{ErrorData: data}}
}

type symlinkPathErrorPacket struct{ w.ErrorResponse }

func (p *symlinkPathErrorPacket) Encode(dst []byte) {
	p.ErrorResponse.Encode(dst)
	// SMB 2.1 uses zero ErrorContextCount and a 32-bit ByteCount for the link data.
	binary.LittleEndian.PutUint16(dst[66:68], 0)
	binary.LittleEndian.PutUint32(dst[68:72], uint32(p.ErrorData.Size()))
}

type symlinkPathPayload []byte

func (p symlinkPathPayload) Size() int         { return len(p) }
func (p symlinkPathPayload) Encode(dst []byte) { copy(dst, p) }
