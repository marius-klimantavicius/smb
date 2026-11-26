// Record one bulk file lifecycle on the disposable Samba fixture.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/hirochachacha/go-smb2"
)

type stageResult struct {
	name    string
	elapsed time.Duration
	err     error
}

func main() {
	payload, err := os.ReadFile(os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	exitCode := 0
	for attempt := 1; attempt <= 2; attempt++ {
		fileName := fmt.Sprintf("bulk-%d.dat", attempt)
		results := probe(os.Args[1], os.Args[2] == "mandatory", fileName, payload)
		fmt.Printf("file\t%s\n", fileName)
		for _, result := range results {
			outcome := "ok"
			if result.err != nil {
				outcome = result.err.Error()
				exitCode = 1
			}
			fmt.Printf("%s\t%.3f\t%s\n", result.name, float64(result.elapsed)/float64(time.Millisecond), outcome)
		}
	}
	os.Exit(exitCode)
}

func probe(port string, requireSigning bool, fileName string, payload []byte) []stageResult {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var results []stageResult
	stage := func(name string, action func() error) bool {
		start := time.Now()
		err := action()
		results = append(results, stageResult{name, time.Since(start), err})
		return err == nil
	}
	dialer := smb2.Dialer{
		MaxCreditBalance: 128,
		Negotiator:       smb2.Negotiator{SpecifiedDialect: 0x0302, RequireMessageSigning: requireSigning},
		Initiator:        &smb2.NTLMInitiator{User: "alice", Password: "secret", Domain: "WORKGROUP"},
	}
	var tcp net.Dialer
	var conn net.Conn
	var session *smb2.Session
	dialed := stage("dial", func() error {
		var err error
		conn, err = tcp.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			return err
		}
		session, err = dialer.DialContext(ctx, conn)
		return err
	})
	if conn != nil {
		defer conn.Close()
	}
	if !dialed {
		return results
	}
	session = session.WithContext(ctx)
	var share *smb2.Share
	if stage("mount", func() error {
		var err error
		share, err = session.Mount(`\\127.0.0.1\share`)
		return err
	}) {
		share = share.WithContext(ctx)
		var file *smb2.File
		if stage("create", func() error {
			var err error
			file, err = share.Create(fileName)
			return err
		}) {
			stage("write", func() error {
				n, err := file.Write(payload)
				if err == nil && n != len(payload) {
					return fmt.Errorf("wrote %d bytes", n)
				}
				return err
			})
			stage("read-slices", func() error {
				segment := make([]byte, 70000)
				for i := 0; i < 8; i++ {
					offset := i * 66000
					n, err := file.ReadAt(segment, int64(offset))
					if err != nil {
						return err
					}
					if n != len(segment) || !bytes.Equal(segment, payload[offset:offset+len(segment)]) {
						return fmt.Errorf("readback mismatch at %d", offset)
					}
				}
				return nil
			})
			stage("seek", func() error {
				position, err := file.Seek(0, io.SeekStart)
				if err == nil && position != 0 {
					return fmt.Errorf("seek returned %d", position)
				}
				return err
			})
			stage("stat", func() error {
				info, err := file.Stat()
				if err == nil && info.Size() != int64(len(payload)) {
					return fmt.Errorf("stat returned size %d", info.Size())
				}
				return err
			})
			stage("flush", file.Sync)
			stage("close", file.Close)
			stage("remove-all", func() error { return share.RemoveAll(fileName) })
			defer runtime.KeepAlive(file)
		}
		stage("unmount", share.Umount)
	}
	stage("logoff", session.Logoff)
	return results
}
