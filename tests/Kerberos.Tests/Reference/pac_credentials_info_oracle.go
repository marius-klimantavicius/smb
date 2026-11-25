// Run from gokrb5 v8.4.4 at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/jcmturner/gokrb5/v8/pac"
	"github.com/jcmturner/gokrb5/v8/types"
)

func main() {
	for _, vector := range []struct {
		name, wire, phase, message string
	}{
		{"opaque", "0000000012000000A500FE5A", "envelope", "key provided is not the correct type"},
		{"unsigned-etype", "00000000FFFFFFFFFF007F", "envelope", "key provided is not the correct type"},
		{"empty", "0000000011000000", "envelope", "key provided is not the correct type"},
		{"empty-header", "", "truncated", "error reading bytes from stream: EOF"},
		{"missing-etype", "00000000", "truncated", "error reading bytes from stream: EOF"},
		{"short-version", "000000", "truncated", "error reading bytes from stream"},
		{"short-etype", "00000000120000", "truncated", "error reading bytes from stream"},
		{"nonzero-version", "EFCDAB8912000000A5", "version", "credentials info version is not zero"},
	} {
		wire, err := hex.DecodeString(vector.wire)
		if err != nil {
			panic(err)
		}
		var info pac.CredentialsInfo
		// The deliberately mismatched key type stops Unmarshal before any cryptographic operation.
		err = info.Unmarshal(wire, types.EncryptionKey{KeyType: -2})
		if err == nil || !strings.Contains(err.Error(), vector.message) {
			panic(fmt.Sprintf("%s: unexpected Go result: %v", vector.name, err))
		}
		if vector.phase == "envelope" {
			if !bytes.Equal(info.PACCredentialDataEncrypted, wire[8:]) {
				panic(vector.name + ": unexpected payload")
			}
			if len(wire) > 8 {
				wire[8] ^= 0xff
				if info.PACCredentialDataEncrypted[0] == wire[8] {
					panic(vector.name + ": payload aliases input")
				}
			}
		}
		payload := fmt.Sprintf("%X", info.PACCredentialDataEncrypted)
		if payload == "" {
			payload = "-"
		}
		diagnostic := "-"
		if vector.phase != "envelope" {
			diagnostic = err.Error()
		}
		fmt.Printf("%s\t%s\t%s\t%08X\t%08X\t%s\t%s\n", vector.name, vector.wire, vector.phase, info.Version, info.EType, payload, diagnostic)
	}

	// The RPC reader uses one buffered read for the entire payload.
	for _, size := range []int{4087, 4088, 4089, 4096, 8192} {
		wire := make([]byte, 8+size)
		wire[4] = 18
		for index := 8; index < len(wire); index++ {
			wire[index] = 0xA5
		}
		var info pac.CredentialsInfo
		err := info.Unmarshal(wire, types.EncryptionKey{KeyType: -2})
		expected := append([]byte(nil), wire[8:]...)
		if size > 4088 {
			if err == nil || err.Error() != "error reading PAC Credetials Data: error reading bytes from stream: <nil>" {
				panic(fmt.Sprintf("size %d: %v", size, err))
			}
			for i := 4088; i < size; i++ {
				expected[i] = 0
			}
		} else if err == nil || !strings.Contains(err.Error(), "key provided is not the correct type") {
			panic(fmt.Sprintf("size %d: %v", size, err))
		}
		if info.Version != 0 || info.EType != 18 || !bytes.Equal(info.PACCredentialDataEncrypted, expected) {
			panic(fmt.Sprintf("size %d: unexpected decoded fields", size))
		}
	}
}
