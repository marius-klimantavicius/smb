package smb2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"github.com/hirochachacha/go-smb2/internal/crypto/ccm"
	"github.com/hirochachacha/go-smb2/internal/crypto/cmac"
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

func TestPortPrimitiveOracle(t *testing.T) {
	desBlock, err := des.NewTripleDESCipher([]byte("0123456789abcdefghijklmn"))
	if err != nil {
		t.Fatal(err)
	}
	mac := cmac.New(desBlock)
	mac.Write([]byte("first part"))
	fmt.Printf("cmac-des-first %x\n", mac.Sum(nil))
	mac.Write([]byte(", remainder"))
	fmt.Printf("cmac-des-full %x\n", mac.Sum(nil))
	mac.Reset()
	fmt.Printf("cmac-des-empty %x\n", mac.Sum(nil))

	block, err := aes.NewCipher([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, nonce, aad := fixtureBytes(37), fixtureBytes(13), fixtureBytes(65280)
	hash := sha256.New()
	for nonceSize := 7; nonceSize <= 13; nonceSize++ {
		for tagSize := 4; tagSize <= 16; tagSize += 2 {
			mode, err := ccm.NewCCMWithNonceAndTagSizes(block, nonceSize, tagSize)
			if err != nil {
				t.Fatal(err)
			}
			for _, size := range []int{0, 19, 32639, 32640, 65279, 65280} {
				sealed := mode.Seal(nil, nonce[:nonceSize], plaintext, aad[:size])
				opened, err := mode.Open(nil, nonce[:nonceSize], sealed, aad[:size])
				if err != nil || !bytes.Equal(opened, plaintext) {
					t.Fatalf("nonce=%d tag=%d aad=%d: %x %v", nonceSize, tagSize, size, opened, err)
				}
				hash.Write(sealed)
			}
		}
	}
	fmt.Printf("ccm-sizes %x\n", hash.Sum(nil))
	mode, _ := ccm.NewCCMWithNonceAndTagSizes(block, 13, 4)
	fmt.Printf("ccm-empty %x\n", mode.Seal(nil, nonce, nil, aad[:19]))
	maximum := fixtureBytes(65536)
	fmt.Printf("ccm-max %x\n", sha256.Sum256(mode.Seal(nil, nonce, maximum[:65535], nil)))
	if mode.Seal(nil, nonce, maximum, nil) != nil {
		t.Fatal("oversize payload accepted")
	}
}

func fixtureBytes(size int) []byte {
	bytes := make([]byte, size)
	for i := range bytes {
		bytes[i] = byte(i*37 + 11)
	}
	return bytes
}
