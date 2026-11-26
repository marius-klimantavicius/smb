// Run alongside generate-read-file.go and file-close_test.go in go-smb2 v1.1.0.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	smb "github.com/hirochachacha/go-smb2"
	"github.com/hirochachacha/go-smb2/internal/erref"
	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

func TestFileModes(t *testing.T) {
	consumer := os.Getenv("SMB_FILE_MODE_CONSUMER")
	if consumer == "" {
		t.Fatal("set SMB_FILE_MODE_CONSUMER to the packaged .NET consumer DLL")
	}

	const modeBits = w.FILE_ATTRIBUTE_READONLY | w.FILE_ATTRIBUTE_DIRECTORY | w.FILE_ATTRIBUTE_REPARSE_POINT
	var attributes []uint32
	for _, background := range []uint32{0, ^uint32(modeBits)} {
		for _, fileType := range []uint32{0, w.FILE_ATTRIBUTE_DIRECTORY, w.FILE_ATTRIBUTE_REPARSE_POINT,
			w.FILE_ATTRIBUTE_DIRECTORY | w.FILE_ATTRIBUTE_REPARSE_POINT} {
			attributes = append(attributes, background|fileType, background|fileType|w.FILE_ATTRIBUTE_READONLY)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer listener.Close()
	go func() {
		// Send the same metadata response bytes to the Go and packaged managed clients.
		for i := 0; i < 2; i++ {
			peer, err := listener.Accept()
			check(err)
			check(peer.SetDeadline(time.Now().Add(15 * time.Second)))
			serveFileModes(peer, attributes)
			peer.Close()
		}
	}()

	var names []string
	for _, attr := range attributes {
		names = append(names, modeName(attr))
	}
	want := goFileModes(listener.Addr().String(), names)
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "dotnet", append([]string{consumer, port}, names...)...)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("packaged consumer: %v\n%s", err, output)
	}
	got := strings.Split(strings.ReplaceAll(string(output), "\r\n", "\n"), "\n")
	expected := strings.Split(want, "\n")
	if len(got) != len(expected) {
		t.Fatalf("packaged consumer returned %d lines, want %d\n%s", len(got), len(expected), output)
	}
	for i, line := range expected {
		if got[i] != line {
			t.Fatalf("observation %d differs\nGo:  %s\n.NET: %s", i+1, line, got[i])
		}
	}
	t.Logf("%d mode observations, stat before and after truncate, %d local directory entry edits, %d fresh entries and the exhaustive mode byte digest agree",
		len(attributes)*4, len(attributes), len(attributes))
}

func modeName(attributes uint32) string { return fmt.Sprintf("mode-%08x", attributes) }

func directoryStat(entry fs.DirEntry) *smb.FileStat {
	info, err := entry.Info()
	check(err)
	again, err := entry.Info()
	check(err)
	stat := info.Sys().(*smb.FileStat)
	if info != stat || again != info || again.Sys() != stat ||
		entry.Name() != stat.Name() || entry.Type() != stat.Mode().Type() || entry.IsDir() != stat.IsDir() {
		panic("directory entry lost its metadata reference or disagrees with its file info")
	}
	return stat
}

func goFileModes(address string, names []string) string {
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(15 * time.Second)))
	dialer := smb.Dialer{MaxCreditBalance: 1, Negotiator: smb.Negotiator{SpecifiedDialect: w.SMB210},
		Initiator: &smb.NTLMInitiator{User: "local", Password: "synthetic", Domain: "FIXTURE"}}
	session, err := dialer.Dial(conn)
	check(err)
	share, err := session.Mount("fixture")
	check(err)
	var output strings.Builder
	printStat := func(operation string, info fs.FileInfo, err error) {
		check(err)
		mode := info.Mode()
		var modeBytes [4]byte
		binary.LittleEndian.PutUint32(modeBytes[:], uint32(mode))
		directory, symlink := 0, 0
		if info.IsDir() {
			directory = 1
		}
		if mode&os.ModeSymlink != 0 {
			symlink = 1
		}
		fmt.Fprintf(&output, "%s\t%s\t%08x\t%08x\t%x\t%03x\t%d\t%d\n", operation, info.Name(),
			info.Sys().(*smb.FileStat).FileAttributes, uint32(mode), modeBytes, uint32(mode.Perm()), directory, symlink)
	}
	for i, name := range names {
		info, err := share.Stat(name)
		printStat("stat", info, err)
		info, err = share.Lstat(name)
		printStat("lstat", info, err)
		flags := os.O_RDONLY
		if i == 0 {
			flags = os.O_RDWR
		}
		opened, err := share.OpenFile(name, flags, 0)
		check(err)
		info, err = opened.Stat()
		printStat("handle", info, err)
		if i == 0 {
			before := info.Sys().(*smb.FileStat)
			check(opened.Truncate(2049))
			refreshed, err := opened.Stat()
			check(err)
			after := refreshed.Sys().(*smb.FileStat)
			if before.Name() != name || after.Name() != name || before.Size() != 31 || before.AllocationSize != 512 ||
				after.Size() != 2049 || after.AllocationSize != 4096 {
				panic("unexpected open-handle stat results across truncate")
			}
			fmt.Fprintf(&output, "resize\t%s\t%d\t%d\t%s\t%d\t%d\n", before.Name(), before.Size(),
				before.AllocationSize, after.Name(), after.Size(), after.AllocationSize)
		}
		check(opened.Close())
	}
	rooted := share.DirFS("listing")
	directory, err := rooted.Open(".")
	check(err)
	reader := directory.(fs.ReadDirFile)
	first, err := reader.ReadDir(1)
	check(err)
	rest, err := reader.ReadDir(-1)
	check(err)
	entries := append(first, rest...)
	if len(first) != 1 || len(entries) != len(names) {
		panic("unexpected directory page lengths")
	}
	type entrySnapshot struct {
		stat  *smb.FileStat
		value smb.FileStat
	}
	originals := make(map[string]entrySnapshot, len(entries))
	for i, entry := range entries {
		stat := directoryStat(entry)
		if entry.Name() != names[i] {
			panic("unexpected directory entry name or page order")
		}
		originals[names[i]] = entrySnapshot{stat, *stat}
		printStat("entry", stat, nil)
	}
	check(directory.Close())
	for i, entry := range entries {
		stat := directoryStat(entry)
		original := originals[names[i]]
		if stat != original.stat || *stat != original.value {
			panic("closing the handle or editing a sibling changed the entry")
		}
		stat.FileName += "-edited"
		stat.FileAttributes ^= w.FILE_ATTRIBUTE_READONLY | w.FILE_ATTRIBUTE_DIRECTORY | w.FILE_ATTRIBUTE_REPARSE_POINT
		stat.EndOfFile, stat.AllocationSize = 17, 512
		stat.CreationTime, stat.LastAccessTime = time.Unix(0, 101), time.Unix(0, -101)
		stat.LastWriteTime = time.Unix(0, 400).In(time.FixedZone("example", 3*3600))
		stat.ChangeTime = time.Unix(0, -205)
		again := directoryStat(entry)
		if again != stat {
			panic("directory entry lost its metadata reference")
		}
		_, offset := again.ModTime().Zone()
		fmt.Fprintf(&output, "edit\t%s\t%08x\t%t\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n",
			entry.Name(), uint32(entry.Type()), entry.IsDir(), again.Size(), stat.AllocationSize, stat.CreationTime.UnixNano(),
			stat.LastAccessTime.UnixNano(), again.ModTime().UnixNano(), offset, stat.ChangeTime.UnixNano())
	}
	fresh, err := fs.ReadDir(rooted, ".")
	check(err)
	if len(fresh) != len(entries) {
		panic("unexpected fresh listing length")
	}
	for _, entry := range fresh {
		stat := directoryStat(entry)
		original, ok := originals[entry.Name()]
		if !ok || stat == original.stat || *stat != original.value {
			panic("fresh listing did not return independent original metadata")
		}
		printStat("fresh", stat, nil)
	}
	check(share.Umount())
	check(session.Logoff())

	var zero smb.FileStat
	printStat("zero", &zero, nil)
	if zero.Size() != 0 || zero.AllocationSize != 0 || !zero.CreationTime.IsZero() ||
		!zero.LastAccessTime.IsZero() || !zero.ModTime().IsZero() || !zero.ChangeTime.IsZero() {
		panic("unexpected metadata on a zero-valued file stat")
	}
	modes := make([]byte, 0x40000*4)
	for attr := uint32(0); attr < 0x40000; attr++ {
		stat := smb.FileStat{FileAttributes: attr}
		binary.LittleEndian.PutUint32(modes[attr*4:], uint32(stat.Mode()))
	}
	fmt.Fprintf(&output, "constructed\t%x\n", sha256.Sum256(modes))
	return output.String()
}

func serveFileModes(peer net.Conn, attributes []uint32) {
	handshake(peer)
	now := &w.Filetime{}
	id := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	open := func(attributes, options uint32) {
		packet := receive(peer, w.SMB2_CREATE)
		if req := w.CreateRequestDecoder(packet.Data()); req.IsInvalid() || req.CreateOptions() != options {
			panic("unexpected CREATE options")
		}
		reply(peer, packet, 1, 0, &w.CreateResponse{
			FileId: id, FileAttributes: attributes,
			CreationTime: now, LastAccessTime: now, LastWriteTime: now, ChangeTime: now,
		})
	}
	queryStat := func(attr uint32, size, allocation uint64) {
		packet := receive(peer, w.SMB2_QUERY_INFO)
		query := w.QueryInfoRequestDecoder(packet.Data())
		if query.IsInvalid() || query.InfoType() != w.SMB2_0_INFO_FILE ||
			query.FileInfoClass() != w.FileAllInformation || *query.FileId().Decode() != *id {
			panic("expected FILE_ALL_INFORMATION for the open handle")
		}
		all := make(modePayload, 96)
		binary.LittleEndian.PutUint32(all[32:], attr)
		binary.LittleEndian.PutUint64(all[40:], allocation)
		binary.LittleEndian.PutUint64(all[48:], size)
		reply(peer, packet, 1, 0, &w.QueryInfoResponse{Output: all})
	}
	for i, attr := range attributes {
		open(attr, 0)
		serveCloseHandle(peer, id, 0)
		open(attr, w.FILE_OPEN_REPARSE_POINT)
		serveCloseHandle(peer, id, 0)

		// File.Stat reads the attribute word at offset 32 of FILE_ALL_INFORMATION.
		open(0, w.FILE_SYNCHRONOUS_IO_NONALERT)
		queryStat(attr, 31, 512)
		if i == 0 {
			packet := receive(peer, w.SMB2_SET_INFO)
			req := w.SetInfoRequestDecoder(packet.Data())
			if req.IsInvalid() || req.InfoType() != w.SMB2_0_INFO_FILE || req.FileInfoClass() != w.FileEndOfFileInformation ||
				*req.FileId().Decode() != *id || req.BufferLength() != 8 || binary.LittleEndian.Uint64(packet[req.BufferOffset():]) != 2049 {
				panic("expected a truncate to 2049 bytes on the same open handle")
			}
			reply(peer, packet, 1, 0, &w.SetInfoResponse{})
			queryStat(attr, 2049, 4096)
		}
		serveCloseHandle(peer, id, 0)
	}

	const recordSize = 96
	page := make(modePayload, recordSize*len(attributes))
	for i, attr := range attributes {
		entry := page[i*recordSize:]
		name := utf16.Encode([]rune(modeName(attr)))
		if i+1 < len(attributes) {
			binary.LittleEndian.PutUint32(entry, recordSize)
		}
		binary.LittleEndian.PutUint32(entry[56:], attr)
		binary.LittleEndian.PutUint32(entry[60:], uint32(len(name)*2))
		for j, code := range name {
			binary.LittleEndian.PutUint16(entry[64+j*2:], code)
		}
	}
	for i := 0; i < 2; i++ {
		open(w.FILE_ATTRIBUTE_DIRECTORY, w.FILE_SYNCHRONOUS_IO_NONALERT)
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 1, 0, &w.QueryDirectoryResponse{Output: page})
		reply(peer, receive(peer, w.SMB2_QUERY_DIRECTORY), 1, erref.STATUS_NO_MORE_FILES, &w.ErrorResponse{})
		serveCloseHandle(peer, id, 0)
	}
	reply(peer, receive(peer, w.SMB2_TREE_DISCONNECT), 1, 0, &treeDisconnectResponse{})
	reply(peer, receive(peer, w.SMB2_LOGOFF), 1, 0, &w.LogoffResponse{})
}

type modePayload []byte

func (p modePayload) Size() int         { return len(p) }
func (p modePayload) Encode(dst []byte) { copy(dst, p) }
