package smb2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"github.com/hirochachacha/go-smb2/internal/crypto/ccm"
	"testing"
)

func TestPortOracle(t *testing.T) {
	key := []byte("0123456789abcdef")
	msg := []byte("encrypted SMB message payload")
	block, _ := aes.NewCipher(key)
	cc, _ := ccm.NewCCMWithNonceAndTagSizes(block, 11, 16)
	gc, _ := cipher.NewGCM(block)
	for _, c := range []cipher.AEAD{cc, gc} {
		nonce := []byte("0123456789ab")[:c.NonceSize()]
		reader := rand.Reader
		rand.Reader = bytes.NewReader(nonce)
		s := session{sessionId: 0x0123456789abcdef, encrypter: c, decrypter: c}
		sealed, err := s.encrypt(msg)
		rand.Reader = reader
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("transform-%d %x\n", c.NonceSize(), sealed)
		decrypted, err := s.decrypt(sealed)
		if err != nil || !bytes.Equal(decrypted, msg) {
			t.Fatalf("decrypt: %x %v", decrypted, err)
		}
	}
	s := session{signer: hmac.New(sha256.New, key)}
	pkt := make([]byte, 65)
	copy(pkt, []byte{0xfe, 'S', 'M', 'B'})
	pkt[64] = 0xff
	fmt.Printf("client-signed %x\n", s.sign(pkt))
	for _, start := range [][]byte{make([]byte, 64), sha512.New().Sum(nil)} {
		for _, m := range [][]byte{[]byte("negotiate"), []byte("session setup")} {
			h := sha512.New()
			h.Write(start)
			h.Write(m)
			start = h.Sum(nil)
		}
		fmt.Printf("preauth %x\n", start)
		fmt.Printf("signing311 %x c2s %x s2c %x\n",
			kdf(key, []byte("SMBSigningKey\x00"), start),
			kdf(key, []byte("SMBC2SCipherKey\x00"), start),
			kdf(key, []byte("SMBS2CCipherKey\x00"), start))
	}
}
