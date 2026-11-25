package encryption_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/encryption"
	"github.com/sonroyaalmerol/go-smb-server/smb/signing"
)

func TestPortOracle(t *testing.T) {
	key := []byte("0123456789abcdef")
	message := []byte("encrypted SMB message payload")
	cipher, err := encryption.NewAESCCM(key)
	if err != nil {
		t.Fatal(err)
	}
	reader := rand.Reader
	defer func() { rand.Reader = reader }()
	rand.Reader = bytes.NewReader([]byte("0123456789a"))
	sealed, err := cipher.Seal(message, 0x0123456789abcdef)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("transform-11 %x\n", sealed)
	opened, err := cipher.Open(sealed)
	if err != nil || !bytes.Equal(opened, message) {
		t.Fatalf("open: %x %v", opened, err)
	}
	rand.Reader = bytes.NewReader([]byte("0123456789a"))
	empty, err := cipher.Seal(nil, 0x0123456789abcdef)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("transform-empty %x\n", empty)
	if opened, err := cipher.Open(empty); err != nil || len(opened) != 0 {
		t.Fatalf("open empty: %x %v", opened, err)
	}
	fmt.Printf("server-out %x server-in %x\n",
		encryption.DeriveServerEncryptionKey(key), encryption.DeriveServerDecryptionKey(key))
}

func TestPortPublicAPI(t *testing.T) {
	// The signed session setup response from the existing go-smb2 TestSign vector.
	packet := decodeHex(t, "fe534d42400001000000000001007f00090000000000000003000000000000000000000000000000020000007bfba3f4"+
		"041393e756a048c9092c4e52dc7037190900000048000900a1073005a0030a0100")
	sessionKey := decodeHex(t, "726d4c454e63516446695457664e5042")
	signingKey := signing.DeriveSigningKey(sessionKey)
	checkDerivedKey(t, signing.DeriveSigningKey, sessionKey, decodeHex(t, "6d151b6134d879c86ef4bff1c0b4566f"))
	signer, err := signing.NewSigner(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	clear(signingKey)
	signed := bytes.Clone(packet)
	clear(signed[48:64])
	for range 2 {
		if err := signer.Sign(signed); err != nil || !bytes.Equal(signed, packet) {
			t.Fatalf("sign: %x %v", signed, err)
		}
	}
	if ok, err := signer.Verify(signed); err != nil || !ok || !bytes.Equal(signed, packet) {
		t.Fatalf("verify: %v %v", ok, err)
	}
	// Sign leaves flags to the caller. Start with the signed flag cleared.
	signed[16] &^= 8
	flags := signed[16]
	if err := signer.Sign(signed); err != nil || signed[16] != flags {
		t.Fatalf("sign changed flags: %x %v", signed[16], err)
	}

	sessionKey = []byte("0123456789abcdef")
	message := []byte("encrypted SMB message payload")
	const sessionID = 0x0123456789abcdef
	outKey := decodeHex(t, "50c96cc98425483ebd6666750ae700ce")
	inKey := decodeHex(t, "f79b38257f299ce830a3faa8e29c4c8a")
	checkDerivedKey(t, encryption.DeriveServerEncryptionKey, sessionKey, outKey)
	checkDerivedKey(t, encryption.DeriveServerDecryptionKey, sessionKey, inKey)
	ccm := newCCM(t, outKey)
	before := bytes.Clone(message)
	sealed, err := ccm.Seal(message, sessionID)
	if err != nil || !bytes.Equal(message, before) || len(sealed) != 52+len(message) {
		t.Fatalf("seal: %x %v", sealed, err)
	}
	clear(message)
	if encryption.TransformHeaderSize != 52 {
		t.Fatalf("transform header size: %d", encryption.TransformHeaderSize)
	}
	input := make([]byte, len(sealed), len(sealed)+1)
	copy(input, sealed)
	checkOpen(t, ccm, input, before)

	if exchange := os.Getenv("SMB_CRYPTO_EXCHANGE"); exchange != "" {
		incoming, err := os.ReadFile(filepath.Join(exchange, "client-to-server.bin"))
		if err != nil {
			t.Fatal(err)
		}
		checkOpen(t, newCCM(t, inKey), incoming, before)
		if err := os.WriteFile(filepath.Join(exchange, "server-to-client.bin"), sealed, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func checkDerivedKey(t *testing.T, derive func([]byte) []byte, input, want []byte) {
	t.Helper()
	before := bytes.Clone(input)
	key := derive(input)
	if !bytes.Equal(key, want) || cap(key) != 32 {
		t.Fatalf("derived key: %x (capacity %d)", key, cap(key))
	}
	clear(key)
	if !bytes.Equal(input, before) || !bytes.Equal(derive(input), want) {
		t.Fatal("derived key shares caller or result storage")
	}
}

func newCCM(t *testing.T, key []byte) *encryption.AESCCM {
	t.Helper()
	key = bytes.Clone(key)
	ccm, err := encryption.NewAESCCM(key)
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	return ccm
}

func checkOpen(t *testing.T, ccm *encryption.AESCCM, sealed, want []byte) {
	t.Helper()
	const size = encryption.TransformHeaderSize
	header := bytes.Clone(sealed[:size])
	opened, err := ccm.Open(sealed)
	if err != nil || !bytes.Equal(opened, want) || !bytes.Equal(sealed[:size], header) {
		t.Fatalf("open: %x %v", opened, err)
	}
	if &opened[0] != &sealed[size] || cap(opened) != cap(sealed)-size {
		t.Fatal("open did not return the payload slice of the caller's buffer")
	}
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
