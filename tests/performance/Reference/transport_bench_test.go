package transport

import (
	"fmt"
	"net"
	"testing"
)

func BenchmarkPortFramedRoundTrip(b *testing.B) {
	for _, size := range []int{256, 4096, 128 * 1024} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			input, output := net.Pipe()
			defer input.Close()
			defer output.Close()
			sender, receiver := NewFramedConn(output), NewFramedConn(input)
			payload := make([]byte, size)
			payload[0], payload[size-1] = 0x7e, 0xa1
			done := make(chan error, 1)
			go func() {
				defer output.Close()
				for i := 0; i <= b.N; i++ {
					if err := sender.WriteMessage(payload); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			checkFrame := func() {
				data, err := receiver.ReadMessage()
				if err != nil || len(data) != size || data[0] != 0x7e || data[size-1] != 0xa1 {
					b.Fatalf("frame: got %d bytes, %v", len(data), err)
				}
			}
			checkFrame()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				checkFrame()
			}
			b.StopTimer()
			if err := <-done; err != nil {
				b.Fatal(err)
			}
		})
	}
}
