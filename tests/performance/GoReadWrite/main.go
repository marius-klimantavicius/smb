package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"sort"
	"time"

	smb "github.com/hirochachacha/go-smb2"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() (err error) {
	address := flag.String("addr", "127.0.0.1:1445", "loopback SMB fixture endpoint")
	size := flag.Int("size", 4096, "payload size in bytes")
	count := flag.Int("count", 200, "operations (or mixed pairs) per connection")
	clients := flag.Int("clients", 4, "parallel connections")
	operation := flag.String("operation", "mixed", "read, write, mixed, create-write-close, or create-denied-write-close")
	sign := flag.Bool("sign", false, "require SMB signing")
	encrypt := flag.Bool("encrypt", false, "use the encryption-required fixture")
	dialect := flag.Uint("dialect", 0x0302, "SMB dialect to offer with -encrypt, in Go integer format")
	probe := flag.Bool("probe", false, "check negotiation and I/O on one untimed read/write pair")
	flag.Parse()

	endpoint, parseErr := netip.ParseAddrPort(*address)
	if parseErr != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		return fmt.Errorf("use a numeric loopback address and a nonzero port")
	}
	if *size < 8 || *count <= 0 || *clients <= 0 {
		return fmt.Errorf("size must be at least 8 bytes and count and clients must be positive")
	}
	switch *operation {
	case "read", "write", "mixed", "create-write-close", "create-denied-write-close":
	default:
		return fmt.Errorf("unsupported operation %q", *operation)
	}
	var specifiedDialect uint16
	if *encrypt {
		if *dialect != 0x0302 && *dialect != 0x0311 {
			return fmt.Errorf("encrypted fixture supports dialect probes for 0x0302 and 0x0311")
		}
		specifiedDialect = uint16(*dialect)
	}
	if *probe {
		*clients, *count, *operation = 1, 1, "mixed"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	files := make([]*benchmarkFile, 0, *clients)
	var capture *wireConn
	for id := 0; id < *clients; id++ {
		file, closeFile, openErr := openFile(ctx, *address, *sign, specifiedDialect, id, *size, *probe)
		if openErr != nil {
			return openErr
		}
		defer func() { err = errors.Join(err, closeFile()) }()
		files = append(files, file)
		capture = file.capture
		if *probe && *encrypt {
			return file.probeEncrypted(specifiedDialect)
		}
		if *operation == "read" {
			for index := 0; index < *count; index++ {
				offset := file.setPayload(index)
				if _, err := file.write(offset); err != nil {
					return fmt.Errorf("seed read case: %w", err)
				}
			}
		}
	}

	if *operation == "create-write-close" || *operation == "create-denied-write-close" {
		return measureFileCycles(files, *operation, *count)
	}

	ready := make(chan struct{}, *clients)
	start := make(chan struct{})
	results := make(chan measurements, *clients)
	completed := make([]measurements, len(files))
	for _, file := range files {
		go func(file *benchmarkFile) {
			result := file.transfer(ready, start, *operation, *count)
			results <- result
		}(file)
	}
	for range files {
		<-ready
	}
	begin := time.Now()
	close(start)
	for index := range completed {
		completed[index] = <-results
	}

	var lastFinish time.Time
	var samples []time.Duration
	var transferErr error
	for _, result := range completed {
		if result.finish.After(lastFinish) {
			lastFinish = result.finish
		}
		samples = append(samples, result.samples...)
		transferErr = errors.Join(transferErr, result.err)
	}
	if transferErr != nil {
		return transferErr
	}

	if *operation == "write" {
		for _, file := range files {
			for index := 0; index < *count; index++ {
				offset := file.setPayload(index)
				if _, err := file.read(offset); err != nil {
					return fmt.Errorf("verify write case: %w", err)
				}
			}
		}
	}
	if capture != nil {
		return capture.check(*size, *sign)
	}

	total := lastFinish.Sub(begin)
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	mibPerSecond := float64(len(samples)) * float64(*size) / (1024 * 1024) / total.Seconds()
	fmt.Printf("operation=%s clients=%d size=%d operations=%d elapsed_ms=%.3f mib_per_second=%.2f p50_us=%.2f p95_us=%.2f p99_us=%.2f\n",
		*operation, *clients, *size, len(samples), float64(total)/float64(time.Millisecond), mibPerSecond,
		percentile(samples, 50), percentile(samples, 95), percentile(samples, 99))
	return nil
}

func percentile(sorted []time.Duration, percent int) float64 {
	index := (len(sorted)*percent+99)/100 - 1
	return float64(sorted[index]) / float64(time.Microsecond)
}

type benchmarkFile struct {
	file    *smb.File
	share   *smb.Share
	name    string
	input   []byte
	output  []byte
	capture *wireConn
}

func openFile(ctx context.Context, address string, sign bool, dialect uint16, id, size int, probe bool) (fixture *benchmarkFile, cleanup func() error, err error) {
	tcp, err := net.DialTimeout("tcp", address, 4*time.Second)
	if err != nil {
		return nil, nil, err
	}
	var conn net.Conn = tcp
	var capture *wireConn
	if probe {
		capture = &wireConn{Conn: tcp}
		conn = capture
	}
	defer func() {
		if err != nil {
			conn.Close()
			if capture != nil && dialect != 0 {
				capture.describeHandshake()
			}
		}
	}()

	dial := smb.Dialer{
		Negotiator: smb.Negotiator{RequireMessageSigning: sign, SpecifiedDialect: dialect},
		Initiator:  &smb.NTLMInitiator{Domain: "WORKGROUP", User: "alice", Password: "secret"},
	}
	session, err := dial.DialContext(ctx, conn)
	if err != nil {
		return nil, nil, fmt.Errorf("negotiate and authenticate: %w", err)
	}
	session = session.WithContext(ctx)
	share, err := session.Mount("share")
	if err != nil {
		return nil, nil, fmt.Errorf("mount share: %w", err)
	}
	share = share.WithContext(ctx)
	name := fmt.Sprintf("perf-%d-%d.bin", os.Getpid(), id)
	file, err := share.Create(name)
	if err != nil {
		return nil, nil, fmt.Errorf("create %s: %w", name, err)
	}
	input := make([]byte, size)
	rand.New(rand.NewSource(int64(id))).Read(input)
	result := &benchmarkFile{file: file, share: share, name: name, input: input, output: make([]byte, size), capture: capture}
	return result, func() error {
		defer conn.Close()
		// The pinned Go server's LOGOFF reply fails the client's signature check.
		return errors.Join(file.Close(), share.Remove(name), share.Umount())
	}, nil
}

func (f *benchmarkFile) setPayload(index int) int64 {
	binary.LittleEndian.PutUint64(f.input, uint64(index))
	return int64(index) * int64(len(f.input))
}

func (f *benchmarkFile) write(offset int64) (time.Duration, error) {
	begin := time.Now()
	n, err := f.file.WriteAt(f.input, offset)
	elapsed := time.Since(begin)
	if n != len(f.input) || err != nil {
		return elapsed, fmt.Errorf("%s: write at %d returned %d bytes and error %v", f.name, offset, n, err)
	}
	return elapsed, nil
}

func (f *benchmarkFile) read(offset int64) (time.Duration, error) {
	begin := time.Now()
	n, err := f.file.ReadAt(f.output, offset)
	elapsed := time.Since(begin)
	if n != len(f.output) || err != nil {
		return elapsed, fmt.Errorf("%s: read at %d returned %d bytes and error %v", f.name, offset, n, err)
	}
	if !bytes.Equal(f.input, f.output) {
		return elapsed, fmt.Errorf("%s: content mismatch at offset %d", f.name, offset)
	}
	return elapsed, nil
}

type measurements struct {
	samples []time.Duration
	finish  time.Time
	err     error
}

func (f *benchmarkFile) transfer(ready chan<- struct{}, start <-chan struct{}, operation string, count int) (result measurements) {
	numSamples := count
	if operation == "mixed" {
		numSamples *= 2
	}
	result.samples = make([]time.Duration, 0, numSamples)
	ready <- struct{}{}
	<-start
	defer func() { result.finish = time.Now() }()

	for index := 0; index < count; index++ {
		offset := f.setPayload(index)
		if operation == "mixed" {
			offset = 0
		}
		if operation != "read" {
			elapsed, err := f.write(offset)
			if err != nil {
				result.err = err
				return
			}
			result.samples = append(result.samples, elapsed)
		}
		if operation != "write" {
			elapsed, err := f.read(offset)
			if err != nil {
				result.err = err
				return
			}
			result.samples = append(result.samples, elapsed)
		}
	}
	return
}
