package signing

import (
	"strconv"
	"testing"
)

func BenchmarkSigningSizes(b *testing.B) {
	for _, size := range []int{80, 113, 256, 4176, 4208, 65648, 1048688} {
		b.Run("Sign"+strconv.Itoa(size), func(b *testing.B) {
			s, err := NewSigner(make([]byte, 16))
			if err != nil {
				b.Fatal(err)
			}
			msg := make([]byte, size)
			msg[0] = 0xfe
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				msg[48], msg[49] = 0, 0
				if err := s.Sign(msg); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Verify"+strconv.Itoa(size), func(b *testing.B) {
			s, err := NewSigner(make([]byte, 16))
			if err != nil {
				b.Fatal(err)
			}
			msg := make([]byte, size)
			msg[0] = 0xfe
			if err := s.Sign(msg); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				ok, err := s.Verify(msg)
				if err != nil || !ok {
					b.Fatal("verify failed", err)
				}
			}
		})
	}
}
