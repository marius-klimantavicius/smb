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

	account := &smb2.NTLMInitiator{User: "alice", Password: "secret", Domain: "WORKGROUP"}
	if len(os.Args) == 5 && os.Args[2] == "custom-auth" {
		password, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		account = &smb2.NTLMInitiator{Domain: os.Args[3], User: os.Args[4], Password: string(password)}
	}
	dialer := smb2.Dialer{Initiator: account}
	pages := len(os.Args) == 3 && os.Args[2] == "directory-pages"
	reads := len(os.Args) == 3 && os.Args[2] == "directory-reads"
	multi := len(os.Args) == 3 && os.Args[2] == "multi-share"
	if pages || reads || multi {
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
	if multi {
		return multiShare(ctx, session)
	}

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
	if reads {
		if err := directoryReads(share); err != nil {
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

func multiShare(ctx context.Context, session *smb2.Session) error {
	names := []string{"documents", "media", "scratch"}
	shares := make([]*smb2.Share, 0, len(names))
	for _, name := range names {
		share, err := session.Mount(name)
		if err != nil {
			return err
		}
		shares = append(shares, share.WithContext(ctx))
	}
	for i, share := range shares {
		data, err := share.ReadFile("seed.txt")
		if err != nil {
			return err
		}
		if string(data) != names[i] {
			return fmt.Errorf("%s: seed belongs to %q", names[i], data)
		}
		if err := share.WriteFile("output.txt", data, 0644); err != nil {
			return err
		}
		if err := share.Umount(); err != nil {
			return err
		}
	}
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

func directoryReads(share *smb2.Share) error {
	for _, scenario := range []struct {
		name, path string
		namesFirst bool
		counts     []int
	}{
		{"zero-metadata", "listing", true, []int{1, 1, 1, 0, 1, 1, 0, -1}},
		{"zero-names", "listing", false, []int{1, 1, 1, 0, 1}},
		{"negative-metadata", "listing", true, []int{1, 1, 1, -2, 1}},
		{"negative-names", "listing", false, []int{1, 1, 1, -2, 1, 1, -1, 0}},
		{"short-metadata", "listing", true, []int{2, 9, 1, 1}},
		{"short-names", "listing", false, []int{2, 9, 1, 1}},
		{"empty", "empty", true, []int{1, 1, 0, -1}},
	} {
		if err := directoryRead(share, scenario.name, scenario.path, scenario.namesFirst, scenario.counts); err != nil {
			return err
		}
	}
	return nil
}

func directoryRead(share *smb2.Share, scenario, path string, namesFirst bool, counts []int) (err error) {
	file, err := share.Open(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	names := namesFirst
	for i, count := range counts {
		operation := "metadata"
		var fields []string
		var eof bool
		if names {
			operation = "names"
			entries, err := file.Readdirnames(count)
			eof = err == io.EOF && entries == nil
			if err != nil && !eof {
				return fmt.Errorf("%s %s %d: entries %v, error %w", scenario, operation, count, entries, err)
			}
			fields = append(fields, entries...)
			if i < 2 && len(entries) > 0 {
				entries[0] = "caller-edited"
			}
		} else {
			entries, err := file.Readdir(count)
			eof = err == io.EOF && entries != nil && len(entries) == 0
			if err != nil && !eof {
				return fmt.Errorf("%s %s %d: entries %v, error %w", scenario, operation, count, entries, err)
			}
			for _, entry := range entries {
				fields = append(fields, fmt.Sprintf("%s:%d", entry.Name(), entry.Size()))
			}
			if i < 2 && len(entries) > 0 {
				edited := *entries[0].(*smb2.FileStat)
				edited.FileName = "caller-edited"
				entries[0] = &edited
			}
		}
		if eof {
			fmt.Printf("%s %s %d EOF\n", scenario, operation, count)
		} else {
			fmt.Printf("%s %s %d %v\n", scenario, operation, count, fields)
		}
		names = !names
	}
	return nil
}
