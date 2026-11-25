package encryption

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"testing"
)

func TestPortOracle(t *testing.T) {
	key := []byte("0123456789abcdef")
	message := []byte("encrypted SMB message payload")
	cipher, err := NewAESCCM(key)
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
	fmt.Printf("server-out %x server-in %x\n",
		DeriveServerEncryptionKey(key), DeriveServerDecryptionKey(key))
}
