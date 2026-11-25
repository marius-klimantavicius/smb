package main

import (
	"context"
	"fmt"
	"io/fs"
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

func printStat(operation string, info fs.FileInfo, err error) {
	check(err)
	stat := info.Sys().(*smb2.FileStat)
	times := []time.Time{stat.CreationTime, stat.LastAccessTime, stat.LastWriteTime, stat.ChangeTime, info.ModTime()}
	fmt.Printf("%s\t%s", operation, info.Name())
	for _, timestamp := range times {
		_, offset := timestamp.Zone()
		fmt.Printf("\t%d %s %d", timestamp.UnixNano(), timestamp.Format("2006-01-02T15:04:05.000000000"), offset)
	}
	fmt.Println()
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var tcp net.Dialer
	conn, err := tcp.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", os.Args[1]))
	check(err)
	defer conn.Close()
	dialer := smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: "alice", Password: "secret", Domain: "WORKGROUP"}}
	session, err := dialer.DialContext(ctx, conn)
	check(err)
	session = session.WithContext(ctx)
	share, err := session.Mount(`\\127.0.0.1\share`)
	check(err)
	share = share.WithContext(ctx)
	dir := share.DirFS("fixtures")

	for _, name := range os.Args[2:] {
		path := `fixtures\` + name
		info, err := share.Stat(path)
		printStat("share", info, err)
		info, err = fs.Stat(dir, name)
		printStat("dirfs", info, err)
		file, err := share.Open(path)
		check(err)
		info, err = file.Stat()
		printStat("open", info, err)
		check(file.Close())
	}
	check(share.Umount())
	check(session.Logoff())
}
