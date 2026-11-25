package smb2

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/hirochachacha/go-smb2/internal/spnego"
	"github.com/hirochachacha/go-smb2/internal/utf16le"
)

func authOracleChallenge(t *testing.T, flags uint32) []byte {
	t.Helper()
	name := utf16le.EncodeStringToBytes("TEST")
	info := append([]byte{1, 0, 8, 0}, name...)
	info = append(info, 6, 0, 4, 0, 0, 0, 0, 0)
	info = append(info, 7, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	binary.LittleEndian.PutUint64(info[len(info)-8:], 133485408000000000)
	info = append(info, 0, 0, 0, 0)

	msg := make([]byte, 56+len(name)+len(info))
	copy(msg, []byte("NTLMSSP\x00"))
	msg[8] = 2
	binary.LittleEndian.PutUint16(msg[12:], uint16(len(name)))
	binary.LittleEndian.PutUint16(msg[14:], uint16(len(name)))
	binary.LittleEndian.PutUint32(msg[16:], 56)
	binary.LittleEndian.PutUint32(msg[20:], flags)
	copy(msg[24:], []byte{1, 35, 69, 103, 137, 171, 205, 239})
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(info)))
	binary.LittleEndian.PutUint16(msg[42:], uint16(len(info)))
	binary.LittleEndian.PutUint32(msg[44:], uint32(56+len(name)))
	copy(msg[56:], name)
	copy(msg[56+len(name):], info)
	wire, err := spnego.EncodeNegTokenResp(1, spnego.NlmpOid, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestPortAuthClientOracle(t *testing.T) {
	previous := rand.Reader
	t.Cleanup(func() { rand.Reader = previous })

	for _, tc := range []struct {
		name  string
		flags uint32
	}{
		{"key-exchange", 0x62888235},
		{"base-key", 0x22888235},
	} {
		challenge := authOracleChallenge(t, tc.flags)
		rand.Reader = bytes.NewReader([]byte{
			0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		})

		initiator := &NTLMInitiator{
			User: "alice", Password: "lab-SMBv2-password", Domain: "TEST-LOCAL",
			Workstation: "SYNTHETIC", TargetSPN: "cifs/test.invalid",
		}
		client := newSpnegoClient([]Initiator{initiator})
		negotiate, err := client.initSecContext()
		if err != nil {
			t.Fatal(err)
		}
		auth, err := client.acceptSecContext(challenge)
		if err != nil {
			t.Fatal(err)
		}
		mic, _ := initiator.ntlm.Session().Sum([]byte("signed-message"), 1)
		fmt.Printf("%s-negotiate %x\n%s-challenge %x\n%s-authenticate %x\n%s-session %x\n%s-signature %x\n",
			tc.name, negotiate, tc.name, challenge, tc.name, auth, tc.name, client.sessionKey(), tc.name, mic)
	}
}
