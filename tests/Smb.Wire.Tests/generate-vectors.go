package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func show(name string, b []byte) { fmt.Printf("%s %X\n", name, b) }

func main() {
	prefix := func() []byte { return []byte{0xA0, 0xB1, 0xC2} }
	data := []byte{0xDE, 0xAD, 0xBE}
	id := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	h := wire.NewHeader(wire.CmdNegotiate)
	h.CreditCharge, h.Credit, h.Flags, h.MessageId, h.TreeId, h.SessionId = 2, 7, wire.FlagServerToRedir, 42, 0xFFFFFFFF, 0x1234
	show("header", h.Append(prefix()))
	h.Flags |= wire.FlagAsyncCommand | wire.FlagSigned
	h.AsyncId, h.Signature, h.NextCommand, h.Status = 0x123456789ABCDE, id, 112, wire.StatusPending
	show("async-header", h.Append(prefix()))

	neg := wire.NegotiateResponse{SecurityMode: wire.SigningEnabled, DialectRevision: wire.DialectSMB302, ServerGuid: id, Capabilities: wire.CapLargeMTU, MaxTransactSize: 65536, MaxReadSize: 1048576, MaxWriteSize: 1048576, SystemTime: 1, ServerStartTime: 2, SecurityBuffer: data}
	show("negotiate-302", neg.Append(prefix()))
	neg.DialectRevision = wire.DialectSMB311
	neg.Contexts = []wire.NegotiateContext{{Type: wire.CtxPreauthIntegrity, Data: data}, {Type: wire.CtxSigning, Data: []byte{1, 0, 2, 0}}}
	show("negotiate-311", neg.Append(prefix()))
	showNegotiateRequest(id)

	session := wire.SessionSetupResponse{SessionFlags: wire.SessionFlagEncryptData, SecurityBuffer: data}
	tree := wire.TreeConnectResponse{ShareType: wire.ShareTypeDisk, ShareFlags: 0x8000, Capabilities: 8, MaximalAccess: 0x1F01FF}
	protocolError := wire.ErrorResponse{ErrorContextCount: 1, ErrorData: data}
	show("session", session.Append(prefix()))
	show("tree", tree.Append(prefix()))
	showTreeGrowth(tree)
	showFixedResponse("tree-disconnect", (wire.TreeDisconnectResponse{}).Append)
	showFixedResponse("logoff", (wire.LogoffResponse{}).Append)
	show("error", protocolError.Append(prefix()))

	create := wire.CreateResponse{FileId: id, OplockLevel: 1, Flags: 2, CreateAction: 3, CreationTime: 4, LastAccessTime: 5, LastWriteTime: 6, ChangeTime: 7, AllocationSize: 8, EndOfFile: 9, FileAttributes: 10}
	close := wire.CloseResponse{Flags: 2, CreationTime: 4, LastAccessTime: 5, LastWriteTime: 6, ChangeTime: 7, AllocationSize: 8, EndOfFile: 9, FileAttributes: 10}
	show("create", create.Append(prefix()))
	show("close", close.Append(prefix()))
	show("read", wire.ReadResponseAppend(prefix(), data))
	read := wire.ReadResponseAlloc(prefix(), 8)
	copy(wire.ReadResponseData(read, len(prefix())), data)
	show("read-allocated", wire.ReadResponseSetCount(read, len(prefix()), len(data)))
	show("write", wire.WriteResponseAppend(prefix(), 5))
	show("query-info", wire.QueryInfoResponseAppend(prefix(), data))
	showFixedResponse("set-info", wire.SetInfoResponseAppend)
	showFixedResponse("flush", wire.FlushResponseAppend)
	showFixedFileResponses(id)
	showFixedResponse("lock", wire.LockResponseAppend)
	show("ioctl", wire.IoctlResponseAppend(prefix(), wire.FSCTLPipeTransceive, id, data, []byte{1, 2}, 1))
	show("ioctl-output-only", wire.IoctlResponseAppend(prefix(), wire.FSCTLPipeTransceive, id, nil, []byte{1, 2}, 1))
	show("ioctl-input-only", wire.IoctlResponseAppend(prefix(), wire.FSCTLPipeTransceive, id, data, nil, 1))
	showFileRequests(id)

	basic := wire.FileBasicInformation{CreationTime: 4, LastAccessTime: 5, LastWriteTime: 6, ChangeTime: 7, FileAttributes: 10}
	standard := wire.FileStandardInformation{AllocationSize: 8, EndOfFile: 9, NumberOfLinks: 11, DeletePending: 1, Directory: 1}
	show("basic", basic.Append(prefix()))
	show("standard", standard.Append(prefix()))
	show("all-information", wire.FileAllInformationAppend(prefix(), basic, standard))
	dir, first := wire.AppendFileDirInfo(prefix(), wire.FileInfo{Name: "hello.txt", EndOfFile: 100, FileAttributes: 0x20})
	dir, next := wire.AppendFileDirInfo(dir, wire.FileInfo{Name: "b.txt"})
	wire.SetNextEntryOffset(dir, first, next)
	show("directory", dir)
	both, _ := wire.AppendFileIdBothDirInfo(prefix(), wire.FileInfo{Name: "日本🙂", CreationTime: 4, LastAccessTime: 5, LastWriteTime: 6, ChangeTime: 7, AllocationSize: 8, EndOfFile: 9, FileAttributes: 10})
	show("id-both-directory", both)
	showDirectoryGrowth("dir", wire.FileDirInfoMinSize, wire.AppendFileDirInfo)
	showDirectoryGrowth("id-both-dir", wire.FileIdBothDirInfoMinSize, wire.AppendFileIdBothDirInfo)
	nameBytes := string([]byte{0xe2, 0x82, 'A', 0xe6, 0x97, 0xa5, 0xf0, 0x9f, 0x99, 0x82, 0xf0, 0x90, 0x80})
	show("utf8-name", wire.UTF16ToBytes(nameBytes))
	dirName, _ := wire.AppendFileDirInfo(prefix(), wire.FileInfo{Name: nameBytes})
	show("utf8-name-dir", dirName)
	bothName, _ := wire.AppendFileIdBothDirInfo(prefix(), wire.FileInfo{Name: nameBytes})
	show("utf8-name-id-both", bothName)
	show("utf16-non-bmp", wire.UTF16ToBytes("日本🙂"))
	show("utf16-rune-truncation", wire.UTF16ToBytes("\xFFA\xFF\x00\U0001D800"))
	fmt.Printf("utf16-surrogates %X\n", wire.UTF16FromBytes([]byte{0x3D, 0xD8, 0x42, 0xDE, 'Z'}))
	fmt.Printf("utf16-isolated-surrogates %X\n", wire.UTF16FromBytes([]byte{0x00, 0xD8, 0x00, 0x00, 0xFF, 0xDF, 0xE5, 0x65}))
	fmt.Printf("filetime-wrap %d:%d\n", wire.FiletimeToTime(1).Unix(), wire.FiletimeToTime(1).Nanosecond())
	fmt.Printf("filetime-nanos %d\n", wire.TimeToFiletime(time.Unix(1, 567).UTC()))
	for _, tc := range []struct {
		seconds int64
		nanos   int32
	}{
		{1, -1}, {-2, -101}, {4, -2147483648}, {-4, 2147483647},
		{-62135596800, 0}, {-62135596799, -1000000000}, {-62135596800, 1},
		{253402300800, -1}, {-62135596801, 1000000100},
		{9223372036854775807, 2000000000}, {-9223372036854775808, -1},
	} {
		fmt.Printf("filetime-parts-%d,%d %d\n", tc.seconds, tc.nanos,
			wire.TimeToFiletime(time.Unix(tc.seconds, int64(tc.nanos))))
	}
	showFiletimeCalendar()
}

func showFiletimeCalendar() {
	zone := time.FixedZone("+05:45", (5*60+45)*60)
	for _, tc := range []struct {
		name  string
		input time.Time
	}{
		{"go-zero-subtick", time.Date(1, 1, 1, 0, 0, 0, 99, time.UTC)},
		{"before-filetime-epoch", time.Date(1600, 12, 31, 23, 59, 59, 999_999_900, time.UTC)},
		{"filetime-epoch", time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"after-filetime-epoch", time.Date(1601, 1, 1, 0, 0, 0, 100, time.UTC)},
		{"leap-day-with-offset", time.Date(1904, 2, 29, 12, 34, 56, 123_456_789, zone)},
		{"before-unix-epoch", time.Date(1969, 12, 31, 23, 59, 59, 999_999_999, time.UTC)},
		{"after-unix-epoch", time.Date(1970, 1, 1, 0, 0, 0, 100, time.UTC)},
		{"managed-max", time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.UTC)},
		{"after-managed-max", time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		input := tc.input
		_, offset := input.Zone()
		encoded := wire.TimeToFiletime(input)
		decoded := wire.FiletimeToTime(encoded)
		fmt.Printf("filetime-calendar-%s %d,%d,%t\t%d\t%s\t%d\t%d\t%d,%d,%t\t%s\n",
			tc.name, input.Unix(), input.Nanosecond(), input.IsZero(), offset,
			filetimeCalendarProjection(input), wire.TimeToFiletime(input.Truncate(100*time.Nanosecond)), encoded,
			decoded.Unix(), decoded.Nanosecond(), decoded.IsZero(), filetimeCalendarProjection(decoded))
	}
}

func filetimeCalendarProjection(t time.Time) string {
	t = t.UTC()
	if t.Year() < 1 || t.Year() > 9999 {
		return "-"
	}
	return t.Format("2006-01-02T15:04:05.0000000Z")
}

func showTreeGrowth(tree wire.TreeConnectResponse) {
	prefix := []byte{0xA0, 0xB1, 0xC2}
	for _, room := range []int{1, 3, 7, 11, 15} {
		backing := bytes.Repeat([]byte{0xFF}, len(prefix)+room)
		copy(backing, prefix)
		if packet := tree.Append(backing[:len(prefix)]); !bytes.Equal(packet, tree.Append(bytes.Clone(prefix))) {
			panic("tree response changed when growing")
		}
		show(fmt.Sprintf("tree-growth-%d", room), backing)
	}
}

func showFileRequests(id [16]byte) {
	request := func(command uint16, length int) []byte {
		header := wire.NewHeader(command)
		return append(header.Append(nil), make([]byte, length-wire.HeaderSize)...)
	}
	endian := binary.LittleEndian

	name := wire.UTF16ToBytes("docs\\résumé.txt")
	nameStart := wire.HeaderSize + 56
	contextStart := (nameStart + len(name) + 7) &^ 7
	create := request(wire.CmdCreate, contextStart+32)
	body := create[wire.HeaderSize:]
	endian.PutUint16(body, 57)
	endian.PutUint32(body[24:], 0x00120089)
	endian.PutUint32(body[28:], 0x20)
	endian.PutUint32(body[32:], 7)
	endian.PutUint32(body[36:], wire.FileOpen)
	endian.PutUint32(body[40:], 0x40)
	endian.PutUint16(body[44:], uint16(nameStart))
	endian.PutUint16(body[46:], uint16(len(name)))
	endian.PutUint32(body[48:], uint32(contextStart))
	endian.PutUint32(body[52:], 32)
	copy(create[nameStart:], name)
	context := create[contextStart:]
	endian.PutUint16(context[4:], 16)
	endian.PutUint16(context[6:], 4)
	endian.PutUint16(context[10:], 24)
	endian.PutUint32(context[12:], 8)
	copy(context[16:], "MxAc")
	endian.PutUint64(context[24:], 132537600000000000)
	var opened wire.CreateRequest
	if err := opened.Parse(create); err != nil {
		panic(err)
	}
	show("create-context-request", create)
	create[nameStart] = 'D'
	fmt.Printf("create-context-fields %02X:%08X:%08X:%08X:%08X:%08X:%X\n", opened.RequestedOplockLevel,
		opened.DesiredAccess, opened.FileAttributes, opened.ShareAccess, opened.CreateDisposition, opened.CreateOptions, opened.Name)

	eaName := []byte{0, 0, 0, 0, 6, 'a', 'u', 't', 'h', 'o', 'r', 0}
	const queryOffset = 112
	query := request(wire.CmdQueryInfo, queryOffset+len(eaName))
	body = query[wire.HeaderSize:]
	endian.PutUint16(body, 41)
	body[2], body[3] = wire.InfoFile, 0x0F // FileFullEaInformation with a FILE_GET_EA_INFORMATION input.
	endian.PutUint32(body[4:], 4096)
	endian.PutUint16(body[8:], queryOffset)
	endian.PutUint32(body[12:], uint32(len(eaName)))
	copy(body[24:], id[:])
	copy(query[queryOffset:], eaName)
	var queried wire.QueryInfoRequest
	if err := queried.Parse(query); err != nil {
		panic(err)
	}
	show("query-info-input-request", query)
	body[24] = 0xFF
	fmt.Printf("query-info-input-fields %02X:%02X:%08X:%08X:%08X:%X\n", queried.InfoType, queried.FileInfoClass,
		queried.OutputBufferLength, queried.AdditionalInfo, queried.Flags, queried.FileId)

	basic := wire.FileBasicInformation{LastWriteTime: 132537600000000000, FileAttributes: 0x20}
	const setOffset = 104
	set := request(wire.CmdSetInfo, setOffset)
	set = basic.Append(set)
	body = set[wire.HeaderSize:]
	endian.PutUint16(body, 33)
	body[2], body[3] = wire.InfoFile, wire.FileBasicInfoClass
	endian.PutUint32(body[4:], uint32(len(set)-setOffset))
	endian.PutUint16(body[8:], setOffset)
	copy(body[16:], id[:])
	var updated wire.SetInfoRequest
	if err := updated.Parse(set); err != nil {
		panic(err)
	}
	show("set-info-padded-request", set)
	body[16] = 0xFF
	set[setOffset+16] = 0x03
	fmt.Printf("set-info-padded-fields %02X:%02X:%X:%X\n", updated.InfoType, updated.FileInfoClass, updated.FileId, updated.Buffer)

	payload := []byte("written bytes")
	const writeOffset = 120
	write := request(wire.CmdWrite, writeOffset+len(payload))
	body = write[wire.HeaderSize:]
	endian.PutUint16(body, 49)
	endian.PutUint16(body[2:], writeOffset)
	endian.PutUint32(body[4:], uint32(len(payload)))
	endian.PutUint64(body[8:], 0x387654321)
	copy(body[16:], id[:])
	copy(write[writeOffset:], payload)
	var written wire.WriteRequest
	if err := written.Parse(write); err != nil {
		panic(err)
	}
	show("write-padded-request", write)
	body[16] = 0xFF
	write[writeOffset] = 'W'
	fmt.Printf("write-padded-fields %08X:%016X:%X:%X\n", written.Length, written.Offset, written.FileId, written.Data)
}

func showFixedFileResponses(id [16]byte) {
	close := wire.CloseResponse{
		Flags: wire.CloseFlagPostQueryAttrib, FileAttributes: 0x2022,
		CreationTime: 132537600000000000, LastAccessTime: 132537600010000017,
		LastWriteTime: 132537600020000123, ChangeTime: 132537600031234567,
		AllocationSize: 0x387655000, EndOfFile: 0x387654321,
	}
	create := wire.CreateResponse{
		FileId: id, OplockLevel: 1, CreateAction: wire.FileOpened, FileAttributes: close.FileAttributes,
		CreationTime: close.CreationTime, LastAccessTime: close.LastAccessTime,
		LastWriteTime: close.LastWriteTime, ChangeTime: close.ChangeTime,
		AllocationSize: close.AllocationSize, EndOfFile: close.EndOfFile,
	}
	showFixedResponse("create-reused", create.Append)
	showFixedResponse("close-reused", close.Append)
	showFixedResponse("write-reused", func(dst []byte) []byte { return wire.WriteResponseAppend(dst, 0xD34E5) })
}

func showFixedResponse(name string, appendResponse func([]byte) []byte) {
	prefix := []byte{0xA0, 0xB1, 0xC2}
	bodyLength := len(appendResponse(nil))
	backing := bytes.Repeat([]byte{0xFF}, len(prefix)+bodyLength+1)
	copy(backing, prefix)
	packet := appendResponse(backing[:len(prefix)])
	if !bytes.Equal(packet, backing[:len(packet)]) || backing[len(packet)] != 0xFF {
		panic(name + " reused storage differs from appended packet")
	}

	growing := bytes.Repeat([]byte{0xFF}, len(packet)-1)
	copy(growing, prefix)
	original := bytes.Clone(growing)
	if grown := appendResponse(growing[:len(prefix)]); !bytes.Equal(grown, packet) || !bytes.Equal(growing, original) {
		panic(name + " append after growth differs from append in place")
	}
	show(name, packet)
}

func showDirectoryGrowth(name string, fixed int, appendEntry func([]byte, wire.FileInfo) ([]byte, int)) {
	prefix := []byte{0xA0, 0xB1, 0xC2}
	info := wire.FileInfo{Name: "abc", EndOfFile: 123, FileAttributes: 0x20}
	for _, room := range []int{fixed + 1, fixed + 7} {
		// Three characters need six bytes of name and two bytes of padding.
		backing := bytes.Repeat([]byte{0xFF}, len(prefix)+room)
		copy(backing, prefix)
		packet, start := appendEntry(backing[:len(prefix)], info)
		if start != len(prefix) {
			panic("unexpected entry start")
		}
		show(fmt.Sprintf("%s-growth-%d-old", name, room), backing)
		if room == fixed+1 {
			show(name+"-growth-packet", packet)
		}
	}
}

func showNegotiateRequest(id [16]byte) {
	body := make([]byte, 104)
	put16 := binary.LittleEndian.PutUint16
	put32 := binary.LittleEndian.PutUint32
	put16(body[0:], 36)
	put16(body[2:], 2)
	put16(body[4:], wire.SigningEnabled)
	put32(body[8:], wire.CapLargeMTU)
	copy(body[12:28], id[:])
	put32(body[28:], wire.HeaderSize+40)
	put16(body[32:], 2)
	put16(body[36:], wire.DialectSMB302)
	put16(body[38:], wire.DialectSMB311)
	put16(body[40:], wire.CtxPreauthIntegrity)
	put16(body[42:], 38)
	put16(body[48:], 1) // Hash algorithm count.
	put16(body[50:], 32)
	put16(body[52:], 1) // SHA-512.
	for i := range 32 {
		body[54+i] = byte(i)
	}
	put16(body[88:], wire.CtxSigning)
	put16(body[90:], 4)
	put16(body[96:], 1) // Signing algorithm count.
	put16(body[98:], 1) // AES-CMAC.

	var request wire.NegotiateRequest
	if err := request.Parse(body); err != nil {
		panic(err)
	}
	show("negotiate-request-311", body)
	fmt.Printf("negotiate-request-fields %04X:%08X:%X:%04X,%04X:%04X-%X,%04X-%X\n",
		request.SecurityMode, request.Capabilities, request.ClientGuid, request.Dialects[0], request.Dialects[1],
		request.Contexts[0].Type, request.Contexts[0].Data, request.Contexts[1].Type, request.Contexts[1].Data)
}
