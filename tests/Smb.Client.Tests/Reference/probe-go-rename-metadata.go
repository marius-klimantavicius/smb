// Check the public go-smb2 v1.1.0 metadata APIs on the ordinary Samba fixture.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
)

const oldName = "old-水"
const newName = "new-水"

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	socket, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+os.Args[1])
	check(err)
	defer socket.Close()
	dialer := smb2.Dialer{
		Negotiator: smb2.Negotiator{SpecifiedDialect: 0x0300},
		Initiator:  &smb2.NTLMInitiator{User: "alice", Password: "secret", Domain: "WORKGROUP"},
	}
	session, err := dialer.DialContext(ctx, socket)
	check(err)
	share, err := session.WithContext(ctx).Mount("share")
	check(err)
	for _, parent := range []string{"file", "directory"} {
		check(share.Mkdir(parent, 0777))
		create(share, parent, 3)
		parentHandle, err := share.Open(parent)
		check(err)

		oldPath, newPath := parent+"/"+oldName, parent+"/"+newName
		checkParent(parentHandle, parent, "before")
		entries, err := share.ReadDir(parent)
		check(err)
		checkListing(share, parent, "before", entries, oldName)
		check(share.Rename(oldPath, newPath))
		checkParent(parentHandle, parent, "renamed")
		_, err = share.Stat(oldPath)
		require(errors.Is(err, os.ErrNotExist), "old path after rename: %v", err)
		entries, err = share.ReadDir(parent)
		check(err)
		checkListing(share, parent, "renamed", entries, newName)

		create(share, parent, 7)
		checkParent(parentHandle, parent, "recreated")
		// Make the first query on the pre-rename handle after both spellings exist.
		entries, err = parentHandle.Readdir(-1)
		check(err)
		checkListing(share, parent, "recreated", entries, newName, oldName)
		check(parentHandle.Close())
		check(share.Remove(oldPath))
		check(share.Remove(newPath))
		check(share.Remove(parent))
	}
	check(share.Umount())
	check(session.Logoff())
}

func create(share *smb2.Share, parent string, version int) {
	path := parent + "/" + oldName
	if parent == "directory" {
		check(share.Mkdir(path, 0777))
	} else {
		check(share.WriteFile(path, make([]byte, version), 0666))
	}
	stamp := time.Unix(1700000000+int64(version), 123456700)
	check(share.Chtimes(path, stamp, stamp))
}

func checkParent(handle *smb2.File, parent, phase string) {
	stat, err := handle.Stat()
	check(err)
	require(handle.Name() == parent && stat.Name() == parent && stat.IsDir(),
		"%s %s: unexpected parent handle name %q or stat %v", parent, phase, handle.Name(), stat)
}

func checkListing(share *smb2.Share, parent, phase string, entries []os.FileInfo, names ...string) {
	require(len(entries) == len(names), "%s %s: %d entries", parent, phase, len(entries))
	for _, name := range names {
		var entry *smb2.FileStat
		for _, candidate := range entries {
			if candidate.Name() == name {
				entry = candidate.Sys().(*smb2.FileStat)
				break
			}
		}
		require(entry != nil, "%s %s: missing entry %s", parent, phase, name)
		upper := strings.ToUpper(name)
		path := parent + "/" + upper
		stat, err := share.Stat(path)
		check(err)
		file, err := share.Open(path)
		check(err)
		handleStat, err := file.Stat()
		check(err)
		require(file.Name() == parent+"\\"+upper, "%s %s: open name %q", parent, phase, file.Name())
		expected := *entry
		expected.FileName = upper
		require(*stat.Sys().(*smb2.FileStat) == expected, "%s %s: path stat %v vs entry %v", parent, phase, stat, entry)
		require(*handleStat.Sys().(*smb2.FileStat) == expected, "%s %s: handle stat %v vs entry %v", parent, phase, handleStat, entry)
		if phase == "before" {
			err = share.Rename(parent+"/"+oldName, parent+"/"+newName)
			var response *smb2.ResponseError
			require(errors.As(err, &response) && uint32(response.Code) == 0xc0000043,
				"%s: rename with open target: %v", parent, err)
			after, err := file.Stat()
			check(err)
			require(*after.Sys().(*smb2.FileStat) == expected, "%s: failed rename changed handle stat", parent)
		}
		check(file.Close())

		version := int64(3)
		if phase == "recreated" && name == oldName {
			version = 7
		}
		size := version
		if parent == "directory" {
			size = 0
		}
		stamp := time.Unix(1700000000+version, 123456700).UnixNano()
		require(entry.IsDir() == (parent == "directory") && entry.Size() == size && entry.ModTime().UnixNano() == stamp,
			"%s %s: unexpected entry %v", parent, phase, entry)
		fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%08x\t%08x\t%d\t%d\n",
			parent, phase, file.Name(), stat.Name(), handleStat.Name(), entry.Name(), entry.Size(), entry.AllocationSize,
			entry.FileAttributes, uint32(entry.Mode()), entry.LastAccessTime.UnixNano(), entry.ModTime().UnixNano())
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func require(condition bool, format string, args ...any) {
	if !condition {
		panic(fmt.Sprintf(format, args...))
	}
}
