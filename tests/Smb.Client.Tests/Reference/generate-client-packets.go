// Run from a disposable copy of go-smb2 v1.1.0 under cmd/client-vectors.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"

	w "github.com/hirochachacha/go-smb2/internal/smb2"
)

type raw []byte

func (value raw) Size() int         { return len(value) }
func (value raw) Encode(dst []byte) { copy(dst, value) }

func emit(name string, value w.Encoder) {
	bytes := make([]byte, value.Size())
	value.Encode(bytes)
	row(name, bytes)
}

func row(name string, value []byte) {
	fmt.Printf("%s\t%x\n", name, value)
}

func emitPrefilled(name string, value w.Encoder) {
	const prefixLength = 3
	backing := bytes.Repeat([]byte{0xa5}, prefixLength+value.Size()+2)
	copy(backing, []byte{0xa0, 0xb1, 0xc2})
	packet := backing[prefixLength : prefixLength+value.Size()]
	var header [64]byte
	copy(packet, header[:])
	value.Encode(packet)
	row(name, backing)
}

func createContext(tag string, data []byte) raw {
	size := 20
	if len(data) != 0 {
		size = 24 + len(data)
	}
	context := make(raw, size)
	binary.LittleEndian.PutUint16(context[4:], 16)
	binary.LittleEndian.PutUint16(context[6:], 4)
	copy(context[16:], tag)
	if len(data) != 0 {
		binary.LittleEndian.PutUint16(context[10:], 24)
		binary.LittleEndian.PutUint32(context[12:], uint32(len(data)))
		copy(context[24:], data)
	}
	return context
}

func main() {
	id := &w.FileId{Persistent: [8]byte{9, 8, 7, 6}, Volatile: [8]byte{5, 4, 3, 2}}
	guid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8}
	time := w.NsecToFiletime(-1234567800)
	contexts := []w.Encoder{raw{0, 0, 0, 0, 11}, raw{0, 0, 0, 0, 22, 33}}
	hash := &w.HashContext{HashAlgorithms: []uint16{1}, HashSalt: []byte{2, 3, 4}}
	cipher := &w.CipherContext{Ciphers: []uint16{2, 1}}
	session := &w.SessionSetupRequest{
		Flags: 3, SecurityMode: 2, Capabilities: 7, Channel: 0x11223344,
		PreviousSessionId: 0x1020304050607080, SecurityBuffer: []byte{1, 2, 3},
	}
	read := &w.ReadRequest{
		Padding: 0xa1, Flags: 2, Length: 5, Offset: 6, FileId: id, MinimumCount: 3,
		Channel: 4, RemainingBytes: 5,
	}
	queryQuota := &w.QueryQuotaInfo{ReturnSingle: true, RestartScan: true}
	sid := w.Sid{Revision: 1, IdentifierAuthority: 0x010203040506, SubAuthority: []uint32{11, 22}}
	other := w.Sid{Revision: 2, IdentifierAuthority: 5, SubAuthority: []uint32{33}}

	emit("filetime", time)
	emit("hash", hash)
	emit("cipher", cipher)
	emit("negotiate-request", &w.NegotiateRequest{
		SecurityMode: 2, Capabilities: 0x44, ClientGuid: guid, Dialects: []uint16{w.SMB311, w.SMB302},
		Contexts: []w.Encoder{hash, cipher},
	})
	emit("session-request", session)
	emit("tree-request", &w.TreeConnectRequest{Flags: 3, Path: `\\server\şhare`})
	emit("create-request", &w.CreateRequest{
		SecurityFlags: 7, RequestedOplockLevel: 8, ImpersonationLevel: 3, SmbCreateFlags: 123,
		DesiredAccess: 22, FileAttributes: 33, ShareAccess: 44, CreateDisposition: 55, CreateOptions: 66,
		Name: "Å", Contexts: contexts,
	})
	createRequest := &w.CreateRequest{
		ImpersonationLevel: 2, DesiredAccess: 0x00120089, ShareAccess: 7, CreateDisposition: 1,
		Name: "水📄", Contexts: []w.Encoder{createContext("QFid", nil), createContext("MxAc", nil)},
	}
	emit("create-ordinary-request", createRequest)
	emitPrefilled("create-ordinary-request-prefilled", createRequest)
	createRequest.Name, createRequest.Contexts = "", nil
	emitPrefilled("create-empty-request-prefilled", createRequest)
	emit("close-request", &w.CloseRequest{Flags: 12, FileId: id})
	emit("flush-request", &w.FlushRequest{FileId: id})
	emit("logoff-request", &w.LogoffRequest{})
	emit("disconnect-request", &w.TreeDisconnectRequest{})
	emit("cancel-request", &w.CancelRequest{PacketHeader: w.PacketHeader{
		Flags: w.SMB2_FLAGS_ASYNC_COMMAND, MessageId: 0x99887766, AsyncId: 0x1020304050607080, SessionId: 7,
	}})
	emit("read-request", read)
	read.ReadChannelInfo = []w.Encoder{raw{0xef, 0x12}}
	emit("read-with-channel-request", read)
	emit("write-request", &w.WriteRequest{
		FileId: id, Flags: 17, Channel: 18, RemainingBytes: 19, Offset: 20,
		WriteChannelInfo: []w.Encoder{raw{0xee, 0x13}}, Data: []byte{0xaa, 0xbb, 0xcc},
	})
	emit("ioctl-request", &w.IoctlRequest{
		CtlCode: 0x99887766, FileId: id, MaxInputResponse: 22, OutputOffset: 33,
		OutputCount: 44, MaxOutputResponse: 55, Flags: 66, Input: raw{1, 2, 3},
	})
	emit("directory-request", &w.QueryDirectoryRequest{
		FileInfoClass: 3, Flags: 6, FileIndex: 11, FileId: id, OutputBufferLength: 1024, FileName: "α*.txt",
	})
	emit("query-request", &w.QueryInfoRequest{
		InfoType: 4, FileInfoClass: 12, OutputBufferLength: 512, AdditionalInformation: 0x99887766,
		Flags: 5, FileId: id, Input: queryQuota,
	})
	link := &w.FileLinkInformationType2Encoder{ReplaceIfExists: 1, RootDirectory: 0x1020304050607080, FileName: "📄"}
	emit("set-request", &w.SetInfoRequest{
		InfoType: 1, FileInfoClass: 11, AdditionalInformation: 0x99887766, FileId: id, Input: link,
	})

	emit("negotiate-response", &w.NegotiateResponse{
		SecurityMode: 2, DialectRevision: w.SMB311, ServerGuid: guid, Capabilities: 0x44,
		MaxTransactSize: 4096, MaxReadSize: 8192, MaxWriteSize: 16384,
		SystemTime: time, ServerStartTime: &w.Filetime{}, SecurityBuffer: []byte{1, 2, 3},
		Contexts: []w.Encoder{hash, cipher},
	})
	emit("session-response", &w.SessionSetupResponse{SessionFlags: 5, SecurityBuffer: []byte{1, 2, 3}})
	emit("session-empty-response", &w.SessionSetupResponse{})
	emit("tree-response", &w.TreeConnectResponse{ShareType: 2, ShareFlags: 7, Capabilities: 8, MaximalAccess: 9})
	emit("logoff-response", &w.LogoffResponse{})
	disconnect := &w.TreeDisconnectResponse{}
	row("disconnect-reported-size", []byte{byte(disconnect.Size())})
	disconnectBytes := make([]byte, 68)
	disconnect.Encode(disconnectBytes)
	row("disconnect-response", disconnectBytes)
	emit("create-response", &w.CreateResponse{
		OplockLevel: 6, Flags: 7, CreateAction: 8, CreationTime: time, LastAccessTime: time,
		LastWriteTime: time, ChangeTime: time, AllocationSize: 64, EndofFile: 17,
		FileAttributes: 0x80, FileId: id, Contexts: contexts,
	})
	createResponse := &w.CreateResponse{
		CreateAction: 1, CreationTime: time, LastAccessTime: time, LastWriteTime: time, ChangeTime: time,
		AllocationSize: 64, EndofFile: 17, FileAttributes: 0x80, FileId: id,
		Contexts: []w.Encoder{createContext("MxAc", []byte{0, 0, 0, 0, 0x89, 0, 0x12, 0}),
			createContext("QFid", []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
				0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})},
	}
	emit("create-ordinary-response", createResponse)
	emitPrefilled("create-ordinary-response-prefilled", createResponse)
	createResponse.Contexts = nil
	emitPrefilled("create-empty-response-prefilled", createResponse)
	emit("close-response", &w.CloseResponse{
		Flags: 6, CreationTime: time, LastAccessTime: time, LastWriteTime: time,
		ChangeTime: time, AllocationSize: 64, EndofFile: 17, FileAttributes: 0x80,
	})
	emit("flush-response", &w.FlushResponse{})
	emit("read-response", &w.ReadResponse{Data: []byte{21, 22, 23}, DataRemaining: 0x99887766})
	emit("write-response", &w.WriteResponse{Count: 12, Remaining: 34})
	emit("ioctl-response", &w.IoctlResponse{
		CtlCode: 0x99887766, FileId: id, Flags: 19, Input: raw{21, 22, 23}, Output: raw{31, 32},
	})
	emit("directory-response", &w.QueryDirectoryResponse{Output: raw{21, 22, 23}})
	emit("query-response", &w.QueryInfoResponse{})
	emit("set-response", &w.SetInfoResponse{})

	small := &w.SmallBufferErrorResponse{RequiredBufferLength: 0x99887766}
	emit("small-buffer", small)
	linkError := &w.SymbolicLinkErrorResponse{UnparsedPathLength: 4, Flags: 1, SubstituteName: "αβγ", PrintName: "γβα"}
	emit("symbolic-link-error", linkError)
	emit("symbolic-link-reparse", &w.SymbolicLinkReparseDataBuffer{Flags: 1, SubstituteName: "αβγ", PrintName: "γβα"})
	errors := w.ErrorContextListResponse{
		&w.ErrorContextResponse{ErrorId: 0x11223344, ErrorData: raw{11, 22, 33}},
		&w.ErrorContextResponse{ErrorId: 0x55667788, ErrorData: small},
	}
	emit("error-contexts", errors)
	emit("compound-error", &w.ErrorResponse{PacketHeader: w.PacketHeader{Command: w.SMB2_CREATE}, ErrorData: errors})
	emit("small-buffer-error", &w.ErrorResponse{PacketHeader: w.PacketHeader{Command: w.SMB2_CREATE}, ErrorData: small})

	emit("hard-link", link)
	emit("rename", &w.FileRenameInformationType2Encoder{ReplaceIfExists: 1, RootDirectory: 7, FileName: "alpha"})
	// Public Share.Rename and Share.Remove use the file ID from CREATE.
	openID := &w.FileId{Persistent: [8]byte{1}, Volatile: [8]byte{2}}
	rename := &w.FileRenameInformationType2Encoder{FileName: `données\水📄.txt`}
	operation := &w.SetInfoRequest{InfoType: w.SMB2_0_INFO_FILE, FileInfoClass: w.FileRenameInformation, FileId: openID, Input: rename}
	emit("share-rename", operation)
	emit("hard-link-no-replace", &w.FileLinkInformationType2Encoder{FileName: rename.FileName})
	deletion := &w.FileDispositionInformationEncoder{DeletePending: 1}
	operation.FileInfoClass, operation.Input = w.FileDispositionInformation, deletion
	emit("share-remove", operation)
	emit("disposition", deletion)
	emit("position", &w.FilePositionInformationEncoder{CurrentByteOffset: -17})
	emit("end-of-file", &w.FileEndOfFileInformationEncoder{EndOfFile: 1234})
	basic := &w.FileBasicInformationEncoder{CreationTime: time, LastWriteTime: time, FileAttributes: 0x80}
	emit("basic", basic)
	emit("sid", &sid)
	emit("quota-none", queryQuota)
	queryQuota.Sids = []w.Sid{sid}
	emit("quota-one", queryQuota)
	queryQuota.Sids = []w.Sid{sid, other}
	emit("quota-many", queryQuota)

	quota := make([]byte, 40+sid.Size())
	binary.LittleEndian.PutUint32(quota, uint32(len(quota)))
	binary.LittleEndian.PutUint32(quota[4:], uint32(sid.Size()))
	time.Encode(quota[8:])
	binary.LittleEndian.PutUint64(quota[16:], 22)
	binary.LittleEndian.PutUint64(quota[24:], 33)
	binary.LittleEndian.PutUint64(quota[32:], 44)
	sid.Encode(quota[40:])
	row("quota-info", quota)

	all := make([]byte, 108)
	basic.Encode(all)
	binary.LittleEndian.PutUint64(all[40:], 64)
	binary.LittleEndian.PutUint64(all[48:], 17)
	binary.LittleEndian.PutUint32(all[56:], 3)
	all[60], all[61] = 1, 2
	binary.LittleEndian.PutUint64(all[64:], 77)
	binary.LittleEndian.PutUint32(all[72:], 88)
	binary.LittleEndian.PutUint32(all[76:], 99)
	binary.LittleEndian.PutUint64(all[80:], 111)
	binary.LittleEndian.PutUint32(all[88:], 222)
	binary.LittleEndian.PutUint32(all[92:], 333)
	binary.LittleEndian.PutUint32(all[96:], 8)
	copy(all[100:], []byte{'f', 0, 'i', 0, 'l', 0, 'e', 0})
	row("file-all", all)

	key := [24]byte{1, 2, 3, 4, 5}
	firstChunk := &w.SrvCopychunk{SourceOffset: 123, TargetOffset: 456, Length: 789}
	emit("copy-chunk", firstChunk)
	emit("copy-chunks", &w.SrvCopychunkCopy{
		SourceKey: key,
		Chunks:    []*w.SrvCopychunk{firstChunk, &w.SrvCopychunk{SourceOffset: -1, TargetOffset: 789, Length: 8}},
	})
	resume := make([]byte, 30)
	copy(resume, key[:])
	binary.LittleEndian.PutUint32(resume[24:], 2)
	resume[28], resume[29] = 6, 7
	row("resume-key", resume)
	copyResponse := make([]byte, 12)
	binary.LittleEndian.PutUint32(copyResponse, 22)
	binary.LittleEndian.PutUint32(copyResponse[4:], 33)
	binary.LittleEndian.PutUint32(copyResponse[8:], 44)
	row("copy-response", copyResponse)

	directory := make([]byte, 72)
	binary.LittleEndian.PutUint32(directory[4:], 57)
	time.Encode(directory[8:])
	binary.LittleEndian.PutUint64(directory[40:], 17)
	binary.LittleEndian.PutUint64(directory[48:], 64)
	binary.LittleEndian.PutUint32(directory[56:], 0x80)
	binary.LittleEndian.PutUint32(directory[60:], 8)
	copy(directory[64:], []byte{'n', 0, 'a', 0, 'm', 0, 'e', 0})
	row("directory-entry", directory)

	d := w.FileAllInformationDecoder(all)
	b := d.BasicInformation()
	tm := b.CreationTime()
	standard := d.StandardInformation()
	fmt.Printf("file-all-values\t%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%s\n",
		tm.Nanoseconds(), b.FileAttributes(), standard.AllocationSize(), standard.EndOfFile(), standard.NumberOfLinks(),
		standard.DeletePending(), standard.Directory(), d.InternalInformation().IndexNumber(),
		d.EaInformation().EaSize(), d.AccessInformation().AccessFlags(), d.PositionInformation().CurrentByteOffset(),
		d.ModeInformation().Mode(), d.AlignmentInformation().AlignmentRequirement(), d.NameInformation().FileName())
}
