package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	smb "github.com/hirochachacha/go-smb2"
)

func main() {
	address := flag.String("addr", "127.0.0.1:1445", "temporary SMB fixture endpoint")
	size := flag.Int("size", 4096, "payload size")
	count := flag.Int("count", 200, "read/write pairs per connection")
	clients := flag.Int("clients", 4, "parallel connections")
	sign := flag.Bool("sign", false, "require SMB signing")
	flag.Parse()
	if *size <= 0 || *count <= 0 || *clients <= 0 {
		fmt.Fprintln(os.Stderr, "size, count, and clients must be positive")
		os.Exit(2)
	}
	var wg sync.WaitGroup
	ready := make(chan struct{}, *clients)
	start := make(chan struct{})
	elapsed := make(chan time.Duration, 2*(*count)*(*clients))
	errs := make(chan error, *clients)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for i := 0; i < *clients; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var signal sync.Once
			reached := func() { signal.Do(func() { ready <- struct{}{} }) }
			defer reached()
			conn, err := net.DialTimeout("tcp", *address, 4*time.Second)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			dial := smb.Dialer{Negotiator: smb.Negotiator{RequireMessageSigning: *sign}, Initiator: &smb.NTLMInitiator{Domain: "WORKGROUP", User: "alice", Password: "secret"}}
			session, err := dial.DialContext(ctx, conn)
			if err != nil {
				errs <- err
				return
			}
			defer session.Logoff()
			share, err := session.Mount("share")
			if err != nil {
				errs <- err
				return
			}
			defer share.Umount()
			name := fmt.Sprintf("perf-%d-%d.bin", os.Getpid(), id)
			file, err := share.Create(name)
			if err != nil {
				errs <- err
				return
			}
			defer share.Remove(name)
			defer file.Close()
			input := make([]byte, *size)
			output := make([]byte, *size)
			rand.New(rand.NewSource(int64(id))).Read(input)
			reached()
			<-start
			for j := 0; j < *count; j++ {
				begin := time.Now()
				n, err := file.WriteAt(input, 0)
				elapsed <- time.Since(begin)
				if n != len(input) || err != nil {
					errs <- fmt.Errorf("write %d %v", n, err)
					return
				}
				begin = time.Now()
				n, err = file.ReadAt(output, 0)
				elapsed <- time.Since(begin)
				if n != len(input) || err != nil || !bytes.Equal(input, output) {
					errs <- fmt.Errorf("read %d %v", n, err)
					return
				}
			}
		}(i)
	}
	for i := 0; i < *clients; i++ {
		<-ready
	}
	begin := time.Now()
	close(start)
	wg.Wait()
	total := time.Since(begin)
	close(errs)
	close(elapsed)
	for err := range errs {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var times []time.Duration
	for t := range elapsed {
		times = append(times, t)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	fmt.Printf("clients=%d size=%d operations=%d throughput=%.1fMiB/s p50=%s p95=%s p99=%s\n", *clients, *size, len(times), float64(*size*len(times))/total.Seconds()/(1024*1024), times[len(times)/2], times[len(times)*95/100], times[len(times)*99/100])
}
