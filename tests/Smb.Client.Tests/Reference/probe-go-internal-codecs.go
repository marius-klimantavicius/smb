package main

import (
	"crypto/aes"
	"crypto/des"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/hirochachacha/go-smb2/internal/crypto/ccm"
	"github.com/hirochachacha/go-smb2/internal/crypto/cmac"
	"github.com/hirochachacha/go-smb2/internal/erref"
	"github.com/hirochachacha/go-smb2/internal/msrpc"
	"github.com/hirochachacha/go-smb2/internal/smb2"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

func unhex(value string) []byte {
	result, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return result
}

func main() {
	const callID = 0x12345678
	bind := msrpc.Bind{CallId: callID}
	packet := make([]byte, bind.Size())
	bind.Encode(packet)
	fmt.Printf("bind %x\n", packet)
	for _, level := range []uint32{0, 1} {
		request := msrpc.NetShareEnumAllRequest{CallId: callID, ServerName: "A📄", Level: level}
		packet = make([]byte, request.Size())
		request.Encode(packet)
		fmt.Printf("enum-%d %x\n", level, packet)
	}

	ack := msrpc.BindAckDecoder(unhex("05000c03100000003800000078563412d016d016b6530000000028000100000000000000" +
		"045d888aeb1cc9119fe808002b10486002000000"))
	fmt.Printf("bind-ack %t %d %d %d %d %x %d %d %08x %d %d %d\n", ack.IsInvalid(), ack.Version(),
		ack.VersionMinor(), ack.PacketType(), ack.PacketFlags(), ack.DataRepresentation(), ack.FragLength(),
		ack.AuthLength(), ack.CallId(), ack.MaxXmitFrag(), ack.MaxRecvFrag(), ack.AssocGroupId())
	fmt.Printf("short-bind-ack %t\n", ack[:24].IsInvalid())

	levelZero := "00000000000000000000020001000000040002000100000008000200" +
		"02000000000000000200000041000000010000000000000005000000"
	response := msrpc.NetShareEnumAllResponseDecoder(unhex("050002031000000050000000785634123800000000000700" + levelZero))
	fmt.Printf("response %t %d %d %d %d %x %d %d %08x %d %d %d\n", response.IsInvalid(), response.Version(),
		response.VersionMinor(), response.PacketType(), response.PacketFlags(), response.DataRepresentation(),
		response.FragLength(), response.AuthLength(), response.CallId(), response.AllocHint(), response.ContextId(),
		response.CancelCount())
	fmt.Printf("response-with-status-5 %t %q\n", response.IsIncomplete(), strings.Join(response.ShareNameList(), ", "))

	const value = "A📄\x00"
	buf := make([]byte, 12)
	copy(buf, unhex("cccccccccccccccccccccccc"))
	fmt.Printf("utf16-encode %d %d %x %x\n", utf16le.EncodedStringLen(value),
		utf16le.EncodeString(buf, value), buf, utf16le.EncodeStringToBytes(value))
	fmt.Printf("utf16-decode %q %q\n", utf16le.DecodeToString(unhex("41003dd8c4dc00000000ff")),
		utf16le.DecodeToString(unhex("00d8ff")))
	fmt.Printf("ntstatus %q %q\n", erref.STATUS_WAIT_0.Error(), erref.NtStatus(0xdeadbeef).Error())

	logoff := smb2.LogoffRequest{PacketHeader: smb2.PacketHeader{
		ChannelSequence: 0x1234, Status: 0xfedcba98, Flags: smb2.SMB2_FLAGS_ASYNC_COMMAND,
		TreeId: 0x11223344, AsyncId: 0x0102030405060708,
	}}
	packet = make([]byte, logoff.Size())
	logoff.Encode(packet)
	fmt.Printf("header-fields %x %x\n", packet[8:12], packet[32:40])
	logoff.ChannelSequence = 0
	logoff.TreeId = 0
	packet = make([]byte, logoff.Size())
	logoff.Encode(packet)
	fmt.Printf("header-fallback-fields %x %x\n", packet[8:12], packet[32:40])

	desBlock, err := des.NewTripleDESCipher([]byte("0123456789abcdefghijklmn"))
	if err != nil {
		panic(err)
	}
	mac := cmac.New(desBlock)
	fmt.Printf("cmac-sizes %d %d\n", mac.Size(), mac.BlockSize())

	aesBlock, err := aes.NewCipher([]byte("0123456789abcdef"))
	if err != nil {
		panic(err)
	}
	mode, err := ccm.NewCCMWithNonceAndTagSizes(aesBlock, 13, 4)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, 13)
	aad := make([]byte, 19)
	for i := range nonce {
		nonce[i] = byte(i*37 + 11)
	}
	for i := range aad {
		aad[i] = byte(i*37 + 11)
	}
	tag := mode.Seal(nil, nonce, nil, aad)
	fmt.Printf("ccm-empty-tag %x\n", tag)
	defer func() {
		if failure := recover(); failure != nil {
			fmt.Printf("ccm-empty-open %v\n", failure)
		}
	}()
	_, err = mode.Open(nil, nonce, tag, aad)
	fmt.Printf("ccm-empty-open %v\n", err)
}
