package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/hirochachacha/go-smb2"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var tcp net.Dialer
	conn, err := tcp.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", os.Args[1]))
	check(err)
	defer conn.Close()

	dialer := smb2.Dialer{Initiator: &smb2.NTLMInitiator{
		User: "alice", Password: "secret", Domain: "WORKGROUP",
	}}
	session, err := dialer.DialContext(ctx, conn)
	check(err)
	session = session.WithContext(ctx)
	share, err := session.Mount("\\\\127.0.0.1\\share")
	check(err)
	share = share.WithContext(ctx)

	file, err := share.Create("hello.txt")
	check(err)
	payload := []byte("Hello world!")
	written, err := file.Write(payload)
	check(err)
	if written != len(payload) {
		panic(fmt.Errorf("wrote %d bytes", written))
	}
	position, err := file.Seek(0, io.SeekStart)
	check(err)
	if position != 0 {
		panic(fmt.Errorf("seek returned %d", position))
	}
	data, err := io.ReadAll(file)
	check(err)

	check(file.Close())
	check(share.Remove("hello.txt"))
	check(share.Umount())
	fmt.Println(string(data))
	if err := session.Logoff(); err != nil {
		var invalid *smb2.InvalidResponseError
		if !errors.As(err, &invalid) {
			check(err)
		}
		fmt.Fprintln(os.Stderr, err)
	}
}
