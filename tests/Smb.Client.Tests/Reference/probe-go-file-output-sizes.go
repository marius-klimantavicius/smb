// Exercise file queries and controls through the public pinned client.
package main

import (
	"context"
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	socket, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+os.Args[1])
	check(err)
	defer socket.Close()
	dialect, err := strconv.ParseUint(os.Args[2], 16, 16)
	check(err)
	credits, err := strconv.ParseUint(os.Args[3], 10, 16)
	check(err)
	dialer := smb2.Dialer{
		MaxCreditBalance: uint16(credits),
		Negotiator:       smb2.Negotiator{SpecifiedDialect: uint16(dialect)},
		Initiator:        &smb2.NTLMInitiator{User: "alice", Password: "secret", Domain: "WORKGROUP"},
	}
	session, err := dialer.DialContext(ctx, socket)
	check(err)
	share, err := session.WithContext(ctx).Mount("share")
	check(err)

	entries, err := share.ReadDir("listing")
	if err == nil {
		if len(entries) != 1 || entries[0].Name() != "entry" || entries[0].Size() != 3 {
			panic(fmt.Sprintf("unexpected listing: %v", entries))
		}
	}
	report("directory", err)
	stat, err := share.Stat("seed.txt")
	checkStat(stat, err)
	report("path-stat", err)

	file, err := share.Open("seed.txt")
	check(err)
	stat, err = file.Stat()
	checkStat(stat, err)
	report("handle-stat", err)
	size, err := file.Seek(0, io.SeekEnd)
	if err == nil && size != 3 {
		panic(fmt.Sprintf("unexpected file size: %d", size))
	}
	report("seek-end", err)
	fs, err := file.Statfs()
	if err == nil && fs.BlockSize() == 0 {
		panic("zero block size")
	}
	report("statfs", err)
	_, err = file.Seek(0, io.SeekStart)
	check(err)
	destination, err := share.Create("copy.txt")
	check(err)
	copied, err := file.WriteTo(destination)
	check(err)
	if copied != 3 {
		panic(fmt.Sprintf("unexpected copy length: %d", copied))
	}
	check(destination.Close())
	check(file.Close())
	data, err := share.ReadFile("copy.txt")
	check(err)
	if string(data) != "abc" {
		panic(fmt.Sprintf("unexpected copy contents: %q", data))
	}
	check(share.Remove("copy.txt"))
	report("copy", nil)
	report("chmod", share.Chmod("seed.txt", 0666))

	check(share.Symlink("seed.txt", "link"))
	report("symlink", nil)
	target, err := share.Readlink("link")
	if err == nil && target != "seed.txt" {
		panic(fmt.Sprintf("unexpected link target: %q", target))
	}
	report("readlink", err)
	check(share.Remove("link"))
	check(share.Umount())
	check(session.Logoff())
}

func checkStat(stat os.FileInfo, err error) {
	if err == nil && (stat.Name() != "seed.txt" || stat.Size() != 3) {
		panic(fmt.Sprintf("unexpected file metadata: %v", stat))
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func report(operation string, err error) {
	if err == nil {
		fmt.Printf("%s\tok\n", operation)
		return
	}
	var response *smb2.ResponseError
	if !errors.As(err, &response) {
		panic(err)
	}
	fmt.Printf("%s\t0x%08x\n", operation, response.Code)
}
