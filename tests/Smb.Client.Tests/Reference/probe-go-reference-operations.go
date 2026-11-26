// This program exercises ordinary operations behind the upstream suite's Mkdir failure.
// Build it from the pinned client module with go build -o PROBE /absolute/path/to/this/file.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"time"

	"github.com/hirochachacha/go-smb2"
)

type observation struct {
	Value any    `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func main() {
	var cfg struct {
		Transport struct {
			Type, Host string
			Port       int
		}
		Conn struct {
			Signing bool
			Dialect uint16
		}
		Session struct {
			User, Passwd, Domain string
		}
		Tree struct {
			Share1, Share2 string
		} `json:"tree_conn"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
		panic(err)
	}
	conn := must(net.DialTimeout(cfg.Transport.Type, fmt.Sprintf("%s:%d", cfg.Transport.Host, cfg.Transport.Port), 5*time.Second))
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dialer := smb2.Dialer{
		Negotiator: smb2.Negotiator{SpecifiedDialect: cfg.Conn.Dialect, RequireMessageSigning: cfg.Conn.Signing},
		Initiator:  &smb2.NTLMInitiator{User: cfg.Session.User, Password: cfg.Session.Passwd, Domain: cfg.Session.Domain},
	}
	session := must(dialer.DialContext(ctx, conn)).WithContext(ctx)
	defer session.Logoff()
	share := must(session.Mount(cfg.Tree.Share1)).WithContext(ctx)
	defer share.Umount()
	if len(os.Args) == 2 && os.Args[1] == "--list-root" {
		names := directoryNames(must(share.ReadDir(".")))
		if err := json.NewEncoder(os.Stdout).Encode(names); err != nil {
			panic(err)
		}
		return
	}
	second := must(session.Mount(cfg.Tree.Share2)).WithContext(ctx)
	defer second.Umount()

	results := map[string]observation{}
	record := func(name string, value any, err error) {
		result := observation{Value: value}
		if err != nil {
			result.Error = err.Error()
		}
		results[name] = result
	}
	read := func(name string, fs *smb2.Share, path string) {
		data, err := fs.ReadFile(path)
		if err != nil {
			record(name, nil, err)
			return
		}
		record(name, map[string]any{"bytes": len(data), "sha256": fmt.Sprintf("%x", sha256.Sum256(data))}, nil)
	}
	list := func(name, dir string) {
		entries, err := share.ReadDir(dir)
		record(name, directoryNames(entries), err)
	}
	info := func(name string, fi os.FileInfo, err error) {
		if err != nil {
			record(name, nil, err)
			return
		}
		record(name, map[string]any{"name": fi.Name(), "bytes": fi.Size(), "mode": fi.Mode().String()}, nil)
	}

	names, err := session.ListSharenames()
	record("share_names", append([]string{}, names...), err)
	read("second_share_read", second, "mounted.txt")
	record("mkdir", nil, share.Mkdir("new-directory", 0755))
	list("list_new_directory", "new-directory")

	data := bytes.Repeat([]byte("smb interoperability fixture\r\n"), 180000)
	record("write_unicode_bulk", nil, share.WriteFile("café-日.txt", data, 0666))
	read("read_unicode_bulk", share, "café-日.txt")
	record("rename_root_file", nil, share.Rename("café-日.txt", "renamed.txt"))
	read("read_old_root_name", share, "café-日.txt")
	read("read_renamed_root_file", share, "renamed.txt")

	if src, err := share.Open("renamed.txt"); err != nil {
		record("open_copy_source", nil, err)
	} else {
		fi, err := src.Stat()
		info("stat_handle", fi, err)
		end, err := src.Seek(0, io.SeekEnd)
		record("seek_end", end, err)
		_, _ = src.Seek(0, io.SeekStart)
		if dst, err := share.Create("copied.txt"); err != nil {
			record("open_copy_destination", nil, err)
		} else {
			n, err := io.Copy(dst, src)
			record("copy", n, err)
			read("read_copied_file", share, "copied.txt")
			record("truncate", nil, dst.Truncate(4))
			record("flush", nil, dst.Sync())
			record("close_copy_destination", nil, dst.Close())
			read("read_truncated_copy", share, "copied.txt")
		}
		record("close_copy_source", nil, src.Close())
	}
	fi, err := share.Stat("renamed.txt")
	info("stat_path", fi, err)
	fi, err = share.Lstat("renamed.txt")
	info("lstat_path", fi, err)
	record("set_times", nil, share.Chtimes("metadata.txt", time.Unix(1136214245, 0), time.Unix(1141846325, 0)))
	record("chmod_readonly", nil, share.Chmod("metadata.txt", 0444))
	record("symlink", nil, share.Symlink("renamed.txt", "link.txt"))
	target, err := share.Readlink("link.txt")
	record("readlink", target, err)

	record("write_nested", nil, share.WriteFile(`nested\transferred.txt`, []byte("nested transfer\n"), 0666))
	record("write_nested_kept", nil, share.WriteFile(`nested\kept.txt`, []byte("nested transfer\n"), 0666))
	read("read_nested", share, `nested\transferred.txt`)
	list("list_nested", "nested")
	matches, err := share.Glob(`nested\*.txt`)
	record("glob_nested", append([]string{}, matches...), err)
	record("remove_nested", nil, share.Remove(`nested\transferred.txt`))
	read("read_removed_nested", share, `nested\transferred.txt`)
	record("remove_all_seeded_tree", nil, share.RemoveAll("remove-tree"))
	list("list_share_root", ".")

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		panic(err)
	}
}

func directoryNames(entries []os.FileInfo) []string {
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names
}
