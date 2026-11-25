package main

import (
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

	session := wire.SessionSetupResponse{SessionFlags: wire.SessionFlagEncryptData, SecurityBuffer: data}
	tree := wire.TreeConnectResponse{ShareType: wire.ShareTypeDisk, ShareFlags: 1, Capabilities: 2, MaximalAccess: 3}
	protocolError := wire.ErrorResponse{ErrorContextCount: 1, ErrorData: data}
	show("session", session.Append(prefix()))
	show("tree", tree.Append(prefix()))
	show("tree-disconnect", (wire.TreeDisconnectResponse{}).Append(prefix()))
	show("logoff", (wire.LogoffResponse{}).Append(prefix()))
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
	show("set-info", wire.SetInfoResponseAppend(prefix()))
	show("flush", wire.FlushResponseAppend(prefix()))
	show("lock", wire.LockResponseAppend(prefix()))
	show("ioctl", wire.IoctlResponseAppend(prefix(), wire.FSCTLPipeTransceive, id, data, []byte{1, 2}, 1))
	show("ioctl-output-only", wire.IoctlResponseAppend(prefix(), wire.FSCTLPipeTransceive, id, nil, []byte{1, 2}, 1))
	show("ioctl-input-only", wire.IoctlResponseAppend(prefix(), wire.FSCTLPipeTransceive, id, data, nil, 1))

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
	show("utf16-non-bmp", wire.UTF16ToBytes("日本🙂"))
	show("utf16-rune-truncation", wire.UTF16ToBytes("\xFFA\xFF\x00\U0001D800"))
	fmt.Printf("utf16-surrogates %X\n", wire.UTF16FromBytes([]byte{0x3D, 0xD8, 0x42, 0xDE, 'Z'}))
	fmt.Printf("utf16-isolated-surrogates %X\n", wire.UTF16FromBytes([]byte{0x00, 0xD8, 0x00, 0x00, 0xFF, 0xDF, 0xE5, 0x65}))
	fmt.Printf("filetime-wrap %d:%d\n", wire.FiletimeToTime(1).Unix(), wire.FiletimeToTime(1).Nanosecond())
	fmt.Printf("filetime-nanos %d\n", wire.TimeToFiletime(time.Unix(1, 567).UTC()))
}
