package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/hirochachacha/go-smb2"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dialer := smb2.Dialer{Initiator: &smb2.NTLMInitiator{
		User: "alice", Password: "secret", Domain: "WORKGROUP",
	}}
	pages := len(os.Args) == 3 && os.Args[2] == "directory-pages"
	if pages {
		dialer.Negotiator.SpecifiedDialect = 0x0302
	}
	matrix := len(os.Args) == 4
	stage := func(name string) {
		if matrix {
			fmt.Println(name)
		}
	}
	if matrix {
		dialect, err := strconv.ParseUint(os.Args[2], 16, 16)
		if err != nil {
			return err
		}
		dialer.Negotiator.SpecifiedDialect = uint16(dialect)
		dialer.Negotiator.RequireMessageSigning = os.Args[3] == "required"
	}

	stage("dial")
	var tcp net.Dialer
	conn, err := tcp.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", os.Args[1]))
	if err != nil {
		return err
	}
	defer conn.Close()

	session, err := dialer.DialContext(ctx, conn)
	if err != nil {
		return err
	}
	session = session.WithContext(ctx)

	stage("mount")
	share, err := session.Mount(`\\127.0.0.1\share`)
	if err != nil {
		return err
	}
	share = share.WithContext(ctx)

	if pages {
		if err := directoryPages(share); err != nil {
			return err
		}
		return share.Umount()
	}

	stage("create")
	file, err := share.Create("hello.txt")
	if err != nil {
		return err
	}
	payload := []byte("Hello world!")

	stage("write")
	written, err := file.Write(payload)
	if err != nil {
		return err
	}
	if written != len(payload) {
		return fmt.Errorf("wrote %d bytes", written)
	}

	stage("seek")
	position, err := file.Seek(0, io.SeekStart)
	if err != nil {
		return err
	}
	if position != 0 {
		return fmt.Errorf("seek returned %d", position)
	}

	stage("read")
	data, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, payload) {
		return fmt.Errorf("read %d bytes with SHA-256 %x", len(data), sha256.Sum256(data))
	}
	if matrix {
		fmt.Printf("readback=%d:%x\n", len(data), sha256.Sum256(data))
	}

	stage("close")
	if err := file.Close(); err != nil {
		return err
	}
	stage("delete")
	if err := share.Remove("hello.txt"); err != nil {
		return err
	}
	stage("unmount")
	if err := share.Umount(); err != nil {
		return err
	}
	if !matrix {
		fmt.Println(string(data))
	}
	stage("logoff")
	if err := session.Logoff(); err != nil {
		var invalid *smb2.InvalidResponseError
		if matrix || !errors.As(err, &invalid) {
			return err
		}
		fmt.Fprintln(os.Stderr, err)
	}
	stage("complete")
	return nil
}

func directoryPages(share *smb2.Share) error {
	whole, err := share.ReadDir("listing")
	if err != nil {
		return err
	}
	for _, entry := range whole {
		fmt.Printf("whole %s %d\n", entry.Name(), entry.Size())
	}
	file, err := share.Open("listing")
	if err != nil {
		return err
	}
	for {
		entries, err := file.Readdir(113)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			fmt.Printf("paged %s %d\n", entry.Name(), entry.Size())
		}
	}
	return file.Close()
}
