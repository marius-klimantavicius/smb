//go:build ignore

// Emit ordinary API examples using the pinned server packages.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func main() {
	header := wire.NewHeader(wire.CmdRead)
	header.Flags = wire.FlagServerToRedir
	header.MessageId = 42
	header.TreeId = 3
	header.SessionId = 7
	headerBytes := header.Append(nil)
	var parsed wire.Header
	must(parsed.Parse(headerBytes))
	fmt.Printf("header\t%x\t%d\t%t\n", headerBytes, parsed.MessageId, parsed.IsResponse())

	start := len(headerBytes)
	buffer := make([]byte, start+16+8)
	copy(buffer, headerBytes)
	for i := start; i < len(buffer); i++ {
		buffer[i] = 0xff
	}
	read := wire.ReadResponseAlloc(buffer[:start], 8)
	fmt.Printf("read-reserved\t%x\n", read)
	copy(wire.ReadResponseData(read, start), []byte("abc"))
	allocatedLength := len(read)
	reserved := read
	read = wire.ReadResponseSetCount(read, start, 3)
	fmt.Printf("read\t%d\t%x\n", allocatedLength, read)
	fmt.Printf("read-reserved-after-commit\t%x\n", reserved)
	copy(wire.ReadResponseData(buffer, start), "xyz")
	appended := wire.ReadResponseAppend(buffer[:start], wire.ReadResponseData(buffer, start)[:3])
	fmt.Printf("read-append-overlap\t%x\n", appended)
	requestFieldViewExamples()
	writeViewExample()
	setInfoAndIoctlViewExamples()
	negotiateResponseExamples()
	responseAppendExamples("error", 8, func(dst, data []byte) []byte {
		return (&wire.ErrorResponse{ErrorContextCount: 2, ErrorData: data}).Append(dst)
	})
	responseAppendExamples("query-info", 8, wire.QueryInfoResponseAppend)
	responseAppendExamples("read", 16, wire.ReadResponseAppend)
	responseAppendExamples("session-setup", 8, func(dst, data []byte) []byte {
		return (&wire.SessionSetupResponse{SessionFlags: wire.SessionFlagEncryptData, SecurityBuffer: data}).Append(dst)
	})
	responseAppendExamples("ioctl", 48, func(dst, data []byte) []byte {
		return wire.IoctlResponseAppend(dst, wire.FSCTLPipeTransceive, [16]byte{1, 2, 3}, nil, data, 1)
	})
	readReservationExample("exact", headerBytes, start+16+8)
	readReservationExample("spare", headerBytes, start+16+8+12)
	readReservationExample("empty", nil, 0)
	readReservationExample("growth", headerBytes, start+4)

	// One SMB 3.1.1 dialect and one preauthentication context (SHA-512, 32-byte salt).
	body := make([]byte, 88)
	put16 := binary.LittleEndian.PutUint16
	put16(body[0:], 36)
	put16(body[2:], 1)
	put16(body[4:], wire.SigningEnabled)
	copy(body[12:28], []byte{0x5c, 0x7e, 0x35, 0x41, 0xd8, 0xc3, 0x43, 0x40, 0xb1, 0x28, 0x34, 0x21, 0x92, 0x2d, 0x52, 0xb3})
	binary.LittleEndian.PutUint32(body[28:], wire.HeaderSize+40)
	put16(body[32:], 1)
	put16(body[36:], wire.DialectSMB311)
	put16(body[40:], wire.CtxPreauthIntegrity)
	put16(body[42:], 38)
	put16(body[48:], 1)
	put16(body[50:], 32)
	put16(body[52:], 1)
	for i := range 32 {
		body[54+i] = byte(i)
	}
	fmt.Printf("negotiate-body\t%x\n", body)
	contextDataViewExamples(body)
	var negotiate wire.NegotiateRequest
	must(negotiate.Parse(body))
	body[54] = 0xAB
	fmt.Printf("negotiate-parsed\t%04x\t%04x\t%x\n",
		negotiate.Dialects[0], negotiate.Contexts[0].Type, negotiate.Contexts[0].Data)
	negotiate.Dialects = []uint16{wire.DialectSMB302, wire.DialectSMB311}
	negotiate.Contexts = []wire.NegotiateContext{
		{Type: wire.CtxPreauthIntegrity},
	}
	negotiate.Contexts[0].Data = body[48:86]
	negotiate.Contexts[0].Data[6] = 0xCD
	fmt.Printf("negotiate-edited\t%d\t%d\t%02x\n",
		len(negotiate.Dialects), len(negotiate.Contexts), body[54])

	backing := []wire.NegotiateContext{{Type: wire.CtxNetname}, {}, {Type: wire.CtxTransport}}
	negotiate.Contexts = backing[1:2:2]
	must(negotiate.Parse(body))
	grownBody := append(bytes.Clone(body), make([]byte, 16)...)
	put16(grownBody[32:], 2)
	grownBody[54] = 0xEF
	put16(grownBody[88:], wire.CtxSigning)
	must(negotiate.Parse(grownBody))
	fmt.Printf("negotiate-segment\t%d\t%04x\t%02x\t%04x\t%04x\n",
		len(negotiate.Contexts), backing[0].Type, backing[1].Data[6], backing[2].Type, negotiate.Contexts[1].Type)
	must(negotiate.Parse(body))
	fmt.Printf("negotiate-detached\t%d\t%02x\n", len(negotiate.Contexts), backing[1].Data[6])
	contextViewExamples()

	dialects := make([]uint16, 3)
	negotiate.Dialects = dialects
	offer := func(values ...uint16) []uint16 {
		b := make([]byte, 36+2*len(values))
		put16(b, 36)
		put16(b[2:], uint16(len(values)))
		for i, d := range values {
			put16(b[36+2*i:], d)
		}
		must(negotiate.Parse(b))
		return negotiate.Dialects
	}
	two := offer(wire.DialectSMB21, wire.DialectSMB30)
	one := offer(wire.DialectSMB302)
	one[0] = wire.DialectSMB311
	fmt.Printf("dialect-views\t%04x\t%04x\t%04x\n", dialects, two, one)
	empty := offer()
	expanded := offer(wire.DialectSMB202, wire.DialectSMB21, wire.DialectSMB30, wire.DialectSMB302)
	expanded[0] = wire.DialectSMB311
	fmt.Printf("dialect-growth\t%d\t%04x\t%04x\t%04x\t%04x\n", len(empty), dialects, two, one, expanded)

	negotiate.Dialects = nil
	single := offer(wire.DialectSMB21)
	four := offer(wire.DialectSMB202, wire.DialectSMB21, wire.DialectSMB30, wire.DialectSMB302)
	four[0] = wire.DialectSMB311
	sharedValue := single[0]
	five := offer(wire.DialectSMB202, wire.DialectSMB21, wire.DialectSMB30, wire.DialectSMB302, wire.DialectSMB311)
	five[0] = wire.DialectSMB30
	fmt.Printf("dialect-implicit-growth\t%04x\t%04x\t%04x\t%04x\n", sharedValue, single[0], four[0], five[0])

	// Start with one visible offer, three writable slots, and sentinels on both sides.
	slots := []uint16{0xaaaa, wire.DialectSMB21, 0, 0, 0xbbbb}
	negotiate.Dialects = slots[1:2:4]
	initialView := negotiate.Dialects
	inCapacity := offer(wire.DialectSMB30, wire.DialectSMB302)
	inCapacity[1] = wire.DialectSMB311
	fmt.Printf("dialect-segment\t%04x\t%04x\t%04x\n", initialView, negotiate.Dialects, slots)
	afterGrowth := offer(wire.DialectSMB202, wire.DialectSMB21, wire.DialectSMB30, wire.DialectSMB302)
	afterGrowth[0] = wire.DialectSMB311
	fmt.Printf("dialect-segment-grown\t%04x\t%04x\t%04x\t%04x\n", initialView, inCapacity, slots, afterGrowth)

	first := wire.FileInfo{Name: "notes.txt", EndOfFile: 72}
	second := wire.FileInfo{Name: "照片", EndOfFile: 42}
	directory, firstStart := wire.AppendFileDirInfo(nil, first)
	directory, secondStart := wire.AppendFileDirInfo(directory, second)
	wire.SetNextEntryOffset(directory, firstStart, secondStart)
	both, _ := wire.AppendFileIdBothDirInfo(nil, second)
	fmt.Printf("directory\t%d\t%x\t%x\n", secondStart, directory, both)
	name := wire.UTF16ToBytes("照片🙂")
	fmt.Printf("name\t%x\t%s\n", name, wire.UTF16FromBytes(name))

	filetime := wire.TimeToFiletime(time.Unix(-1, 500_000_000))
	timestamp := wire.FiletimeToTime(filetime)
	fmt.Printf("filetime\t%d\t%d\t%d\t%t\n",
		filetime, timestamp.Unix(), timestamp.Nanosecond(), wire.FiletimeToTime(0).IsZero())

	status := wire.NewNTError(wire.StatusAccessDenied)
	initial := status.Error()
	status.Status = wire.StatusNotSupported
	var zero wire.NTError
	zeroMessage := zero.Error()
	zero.Status = 0xDEADBEEF
	fmt.Printf("status\t%s\t%s\t%s\t%s\n", initial, status.Error(), zeroMessage, zero.Error())

	echo := wire.NewHeader(wire.CmdEcho)
	echo.Flags = wire.FlagServerToRedir
	echo.MessageId = 43
	echo.SessionId = 7
	echoMessage := append(echo.Append(nil), 4, 0, 0, 0)
	transportExamples(read, echoMessage)
}

func requestFieldViewExamples() {
	var tree wire.TreeConnectRequest
	var session wire.SessionSetupRequest
	var create wire.CreateRequest
	var query wire.QueryDirectoryRequest
	for _, tc := range []struct {
		name        string
		command     uint16
		size        uint16
		fieldOffset int
		parse       func([]byte) error
		field       func() []byte
	}{
		{"tree-connect", wire.CmdTreeConnect, 9, 4, tree.Parse, func() []byte { return tree.Path }},
		{"session-setup", wire.CmdSessionSetup, 25, 12, session.Parse, func() []byte { return session.SecurityBuffer }},
		{"create", wire.CmdCreate, 57, 44, create.Parse, func() []byte { return create.Name }},
		{"query-directory", wire.CmdQueryDirectory, 33, 24, query.Parse, func() []byte { return query.FileName }},
	} {
		packet := make([]byte, 132)
		header := wire.NewHeader(tc.command)
		header.EncodeAt(packet)
		body := packet[wire.HeaderSize:]
		binary.LittleEndian.PutUint16(body, tc.size)
		binary.LittleEndian.PutUint16(body[tc.fieldOffset:], 128)
		binary.LittleEndian.PutUint16(body[tc.fieldOffset+2:], 4)
		copy(packet[128:], []byte{'x', 0, 'y', 0})
		must(tc.parse(packet))
		view := tc.field()
		view[0] = 'a'
		packet[130] = 'b'
		binary.LittleEndian.PutUint16(body[tc.fieldOffset+2:], 0)
		must(tc.parse(packet))
		view[0] = 'z'
		fmt.Printf("field-view-%s\t%x\t%x\t%d\n", tc.name, packet[128:], tc.field(), len(tc.field()))
	}
}

func writeViewExample() {
	const offset = 116
	storage := bytes.Repeat([]byte{0xcc}, 125)
	packet := storage[3:123]
	header := wire.NewHeader(wire.CmdWrite)
	header.EncodeAt(packet)
	clear(packet[wire.HeaderSize:])
	binary.LittleEndian.PutUint16(packet[64:], 49)
	binary.LittleEndian.PutUint16(packet[66:], offset)
	binary.LittleEndian.PutUint32(packet[68:], 3)
	copy(packet[offset:], "abc")
	var req wire.WriteRequest
	must(req.Parse(packet))
	data := req.Data
	data[0] = 'x'
	packet[offset+1] = 'y'
	fmt.Printf("write-view\t%x\t%x\t%d\n", req.Data, packet[offset:offset+3], len(data))
	binary.LittleEndian.PutUint32(packet[68:], 0)
	must(req.Parse(packet))
	data[2] = 'z'
	fmt.Printf("write-view-retained\t%x\t%d\t%02x%02x\n", packet[offset:offset+3], len(req.Data), storage[2], storage[123])
}

func contextDataViewExamples(template []byte) {
	const bodyStart = 3
	const signingOffset = 88
	const bodyLength = signingOffset + 16
	storage := bytes.Repeat([]byte{0xcc}, bodyStart+bodyLength+2)
	first := storage[bodyStart : bodyStart+bodyLength]
	clear(first)
	copy(first, template)
	put16 := binary.LittleEndian.PutUint16
	put16(first[32:], 2)
	put16(first[signingOffset:], wire.CtxSigning)
	put16(first[signingOffset+2:], 4)
	copy(first[signingOffset+8:], []byte{1, 0, 1, 0})

	var request wire.NegotiateRequest
	must(request.Parse(first))
	preauth, signing := request.Contexts[0].Data, request.Contexts[1].Data
	preauth[6] = 0xa1
	first[55] = 0xa2
	signing[2] = 2
	fmt.Printf("context-data-views\t%x\t%x\t%x\n", request.Contexts[0].Data, request.Contexts[1].Data, storage)

	second := bytes.Clone(template)
	must(request.Parse(second))
	preauth[6] = 0xb1
	signing[2] = 1
	request.Contexts[0].Data[6] = 0xb2
	fmt.Printf("context-data-retained\t%x\t%x\t%x\t%x\t%x\n",
		preauth, signing, request.Contexts[0].Data, storage, second)

	empty := bytes.Clone(first[:signingOffset+8])
	put16(empty[signingOffset+2:], 0)
	must(request.Parse(empty))
	emptyCount, emptyLength := len(request.Contexts), len(request.Contexts[1].Data)
	legacy := bytes.Clone(template[:38])
	clear(legacy[28:34])
	put16(legacy[36:], wire.DialectSMB302)
	must(request.Parse(legacy))
	fmt.Printf("context-data-empty\t%d\t%d\t%d\n", emptyCount, emptyLength, len(request.Contexts))

	err := request.Parse(first[:signingOffset+11])
	fmt.Printf("context-data-truncated\t%v\t%d\n", err, len(request.Contexts))
}

func contextViewExamples() {
	var request wire.NegotiateRequest
	offer := func(count int, marker byte) []wire.NegotiateContext {
		body := make([]byte, 40+count*16)
		put16 := binary.LittleEndian.PutUint16
		put16(body, 36)
		put16(body[2:], 1)
		binary.LittleEndian.PutUint32(body[28:], wire.HeaderSize+40)
		put16(body[32:], uint16(count))
		put16(body[36:], wire.DialectSMB311)
		for i := range count {
			pos := 40 + i*16
			put16(body[pos:], wire.CtxNetname)
			put16(body[pos+2:], 1)
			body[pos+8] = marker
		}
		must(request.Parse(body))
		return request.Contexts
	}
	first := offer(1, 'a')
	second := offer(2, 'b')
	short := offer(1, 'c')
	empty := offer(0, 0)
	regrown := offer(2, 'd')
	fmt.Printf("context-views\t%d:%s\t%d:%s\t%d:%s\t%d\t%d:%s\n",
		len(first), first[0].Data, len(second), second[0].Data, len(short), short[0].Data, len(empty), len(regrown), regrown[0].Data)

	request.Contexts = make([]wire.NegotiateContext, 17)
	grown := offer(18, 'e')
	rounded := offer(35, 'f')
	detached := offer(36, 'g')
	offer(1, 'h')
	fmt.Printf("context-rounded-growth\t%d:%s\t%d:%s\t%d:%s\n",
		len(grown), grown[0].Data, len(rounded), rounded[0].Data, len(detached), detached[0].Data)

	slots := []wire.NegotiateContext{{Type: 0xaaaa}, {Data: []byte("i")}, {}, {}, {Type: 0xbbbb}}
	request.Contexts = slots[1:2:4]
	initial := request.Contexts
	inCapacity := offer(3, 'j')
	afterGrowth := offer(4, 'k')
	offer(1, 'l')
	fmt.Printf("context-segment-grown\t%d:%s\t%d:%s\t%d:%s\t%04x\t%s\t%04x\n",
		len(initial), initial[0].Data, len(inCapacity), inCapacity[2].Data, len(afterGrowth), afterGrowth[0].Data,
		slots[0].Type, slots[3].Data, slots[4].Type)
}

func negotiateResponseExamples() {
	for _, dialect := range []uint16{wire.DialectSMB302, wire.DialectSMB311} {
		total := 67
		if dialect == wire.DialectSMB311 {
			total = 104 // 64 fixed, three security bytes, padding, two aligned contexts.
		}
		for _, room := range []int{total - 1, total, total + 12} {
			prefix := []byte{1, 2}
			backing := bytes.Repeat([]byte{0xcc}, len(prefix)+room)
			copy(backing, prefix)
			tail := backing[len(prefix):]
			copy(tail[4:], "sec")
			copy(tail[56:], "abc")
			copy(tail[61:], "xyz")
			r := wire.NegotiateResponse{
				DialectRevision: dialect,
				SecurityBuffer:  tail[4:7],
				Contexts: []wire.NegotiateContext{
					{Type: wire.CtxNetname, Data: tail[56:59]},
					{Type: wire.CtxTransport, Data: tail[61:64]},
				},
			}
			response := r.Append(backing[:len(prefix)])
			fmt.Printf("negotiate-response-%04x-%d\t%x\t%x\n", dialect, room, response, tail)
		}
	}
}

func responseAppendExamples(name string, fixed int, appendResponse func([]byte, []byte) []byte) {
	for _, scenario := range []struct {
		name            string
		room, dataStart int
	}{
		{"staged", fixed + 3, fixed},
		{"overlap", fixed + 4, fixed + 1},
		{"header", fixed + 3, 0},
		{"growth-after-header", fixed, 0},
		{"three-free-bytes", 3, 0},
		{"seven-free-bytes", 7, 0},
	} {
		prefix := []byte{0xab, 0xcd}
		backing := bytes.Repeat([]byte{0xff}, len(prefix)+scenario.room)
		copy(backing, prefix)
		tail := backing[len(prefix):]
		data := tail[scenario.dataStart : scenario.dataStart+3]
		copy(data, "xyz")
		packet := appendResponse(backing[:len(prefix):len(backing)], data)
		fmt.Printf("append-%s-%s\t%x\t%x\n", name, scenario.name, packet, tail)
	}
}

func readReservationExample(name string, prefix []byte, capacity int) {
	var storage []byte
	if capacity != 0 {
		storage = bytes.Repeat([]byte{0xff}, capacity)
		copy(storage, prefix)
	}
	start := len(prefix)
	reserved := wire.ReadResponseAlloc(storage[:start:capacity], 8)
	reused := len(storage) != 0 && &reserved[0] == &storage[0]
	initial := fmt.Sprintf("%x", reserved)
	data := wire.ReadResponseData(reserved, start)
	copy(data, "abcdefgh")
	committed := wire.ReadResponseSetCount(reserved, start, 3)
	fmt.Printf("read-alloc-%s\t%t\t%d\t%s\t%x\t%x\t%x\n",
		name, reused, len(data), initial, committed, reserved, storage)
}

func transportExamples(read, echo []byte) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	framed := transport.NewFramedConn(raw)
	stream := make([]byte, transport.HeaderLen+len(read))
	binary.BigEndian.PutUint32(stream, uint32(len(read)))
	copy(stream[transport.HeaderLen:], read)
	stream = binary.BigEndian.AppendUint32(stream, uint32(len(echo)))
	stream = append(stream, echo...)
	go func() {
		_, err := peer.Write(stream)
		must(err)
		must(peer.Close())
	}()
	first, err := framed.ReadMessage()
	must(err)
	fmt.Printf("stream-read\t%x\n", first)
	data := first[wire.HeaderSize+16:]
	copy(data, "xyz")
	fmt.Printf("stream-read-edited\t%x\t%x\n", first, data)
	second, err := framed.ReadMessage()
	must(err)
	fmt.Printf("stream-echo\t%x\n", second)
	fmt.Printf("stream-reused\t%t\n", &first[0] == &second[0])
	_, err = framed.ReadMessage()
	fmt.Printf("stream-eof\t%t\t%t\t%v\n", errors.Is(err, io.EOF), framed.Underlying() == raw, err)
	fmt.Printf("stream-input\t%x\n", stream)

	firstEnd := transport.HeaderLen + len(read)
	readFragments("stream-fragmented", stream[:2], stream[2:7], stream[7:firstEnd])
	readFragments("stream-short-header", stream[:3])
	readFragments("stream-short-body", stream[:7])
	readFragments("stream-no-body", stream[:transport.HeaderLen])

	output, receiver := net.Pipe()
	defer output.Close()
	defer receiver.Close()
	done := make(chan error, 1)
	go func() {
		done <- transport.NewFramedConn(output).WriteMessage(echo)
	}()
	written := make([]byte, transport.HeaderLen+len(echo))
	_, err = io.ReadFull(receiver, written)
	must(err)
	must(<-done)
	fmt.Printf("stream-written\t%x\n", written)
}

func readFragments(label string, fragments ...[]byte) {
	raw, peer := net.Pipe()
	defer raw.Close()
	go func() {
		defer peer.Close()
		for _, fragment := range fragments {
			_, err := peer.Write(fragment)
			must(err)
		}
	}()
	message, err := transport.NewFramedConn(raw).ReadMessage()
	if err == nil {
		fmt.Printf("%s\t%x\n", label, message)
		return
	}
	fmt.Printf("%s\t%t\t%t\t%v\n", label, errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), err)
}

func setInfoAndIoctlViewExamples() {
	const infoOffset = 104
	infoStorage := bytes.Repeat([]byte{0xcc}, 121)
	infoPacket := infoStorage[3:119]
	infoHeader := wire.NewHeader(wire.CmdSetInfo)
	infoHeader.EncodeAt(infoPacket)
	clear(infoPacket[wire.HeaderSize:])
	binary.LittleEndian.PutUint16(infoPacket[64:], 33)
	infoPacket[66], infoPacket[67] = wire.InfoFile, wire.FileEndOfFileInformation
	binary.LittleEndian.PutUint32(infoPacket[68:], 8)
	binary.LittleEndian.PutUint16(infoPacket[72:], infoOffset)
	infoPacket[80] = 1
	binary.LittleEndian.PutUint64(infoPacket[infoOffset:], 72)
	var setInfo wire.SetInfoRequest
	must(setInfo.Parse(infoPacket))
	info := setInfo.Buffer
	binary.LittleEndian.PutUint64(info, 144)
	infoPacket[infoOffset+1] = 1
	fmt.Printf("set-info-view\t%d\t%d\t%x\t%x\t%x\t%d\n", setInfo.InfoType, setInfo.FileInfoClass, setInfo.FileId,
		setInfo.Buffer, infoPacket[infoOffset:infoOffset+8], len(info))

	secondInfo := bytes.Clone(infoPacket)
	secondInfo[80] = 2
	binary.LittleEndian.PutUint32(secondInfo[68:], 0)
	must(setInfo.Parse(secondInfo))
	binary.LittleEndian.PutUint64(info, 512)
	fmt.Printf("set-info-view-retained\t%x\t%x\t%d\t%x\t%02x%02x\n", infoPacket[infoOffset:infoOffset+8],
		secondInfo[infoOffset:infoOffset+8], len(setInfo.Buffer), setInfo.FileId, infoStorage[2], infoStorage[119])

	secondInfo[66], secondInfo[67], secondInfo[80] = wire.InfoFilesystem, wire.FileFsSizeInformation, 3
	binary.LittleEndian.PutUint32(secondInfo[68:], 16)
	err := setInfo.Parse(secondInfo)
	fmt.Printf("set-info-view-invalid\t%v\t%d\t%d\t%d\t%x\n", err, setInfo.InfoType, setInfo.FileInfoClass,
		len(setInfo.Buffer), setInfo.FileId)

	const inputOffset = 124
	pipeStorage := bytes.Repeat([]byte{0xcc}, 134)
	pipePacket := pipeStorage[3:131]
	pipeHeader := wire.NewHeader(wire.CmdIoctl)
	pipeHeader.EncodeAt(pipePacket)
	clear(pipePacket[wire.HeaderSize:])
	binary.LittleEndian.PutUint16(pipePacket[64:], 57)
	binary.LittleEndian.PutUint32(pipePacket[68:], wire.FSCTLPipeTransceive)
	pipePacket[72] = 4
	binary.LittleEndian.PutUint32(pipePacket[88:], inputOffset)
	binary.LittleEndian.PutUint32(pipePacket[92:], 3)
	binary.LittleEndian.PutUint32(pipePacket[104:], 4096)
	binary.LittleEndian.PutUint32(pipePacket[108:], 1)
	copy(pipePacket[inputOffset:], "abc")
	var ioctl wire.IoctlRequest
	must(ioctl.Parse(pipePacket))
	input := ioctl.Input
	input[0] = 'x'
	pipePacket[inputOffset+1] = 'y'
	fmt.Printf("ioctl-view\t%x\t%x\t%d\t%d\t%x\t%x\t%d\n", ioctl.CtlCode, ioctl.FileId, ioctl.MaxOutputResponse,
		ioctl.Flags, ioctl.Input, pipePacket[inputOffset:inputOffset+3], len(input))

	secondPipe := bytes.Clone(pipePacket)
	binary.LittleEndian.PutUint32(secondPipe[68:], wire.FSCTLQueryNetworkInterfaceInfo)
	secondPipe[72] = 5
	clear(secondPipe[88:96])
	binary.LittleEndian.PutUint32(secondPipe[104:], 8192)
	must(ioctl.Parse(secondPipe))
	input[2] = 'z'
	fmt.Printf("ioctl-view-omitted\t%x\t%x\t%d\t%x\t%x\t%02x%02x\n", ioctl.CtlCode, ioctl.FileId, ioctl.MaxOutputResponse,
		ioctl.Input, secondPipe[inputOffset:inputOffset+3], pipeStorage[2], pipeStorage[131])

	binary.LittleEndian.PutUint32(secondPipe[88:], uint32(len(secondPipe)-1))
	binary.LittleEndian.PutUint32(secondPipe[92:], 3)
	must(ioctl.Parse(secondPipe))
	fmt.Printf("ioctl-view-out-of-range\t%x\t%x\n", ioctl.Input, pipePacket[inputOffset:inputOffset+3])
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
