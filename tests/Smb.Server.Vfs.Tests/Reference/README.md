# Local share symbolic link fixtures

Copy `links_test.go` into `smb/vfs` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. From that checkout run the following.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortInShareLinkMetadata$' -v ./smb/vfs
```

The C# and Go runners verify link metadata, removal below a directory alias, and the original path used by a listing after an alias rename. The C# VFS runner also checks its restricted share policy and Windows junction handling. Windows must grant the process permission to create test symbolic links.

```sh
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

## Directory listing during file changes

Copy `directory_mutation_test.go` into `smb/vfs` in the pinned Go checkout. Run the fixture with Go 1.26.0 on the target OS.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortDirectoryEntryMetadataTiming$' -v ./smb/vfs
```

The fixture starts a listing of three one-byte files. After the first result it grows `b` to three bytes, removes `c`, and creates the four-byte `d`. Both the Go and managed fixtures enumerate the same listing again after the first pass completes.

| Platform | First pass, name and size | Second pass, name and size |
| --- | --- | --- |
| Linux ext4 | `a:1 b:3` | `a:1 b:3 d:4` |
| Windows Server 2022 NTFS | `a:1 b:1 c:1` | `a:1 b:3 d:4` |

Go sorts the names before yielding any results. On Linux ext4, it reads metadata for each normal entry after the name matches and skips failed lookups. Windows supplies metadata with the directory records, so entries from the first pass retain their original sizes and `c` still appears. The managed VFS also checks that a suspended Unix listing ends if the directory is replaced and that an out-of-share link replacement is denied.

## Filesystem search pattern fixtures

The C# VFS runner reads `file-pattern.json`. From this directory, verify its expected results against the Go standard library on the current OS.

```sh
GOTOOLCHAIN=go1.26.0 go test file_pattern_test.go
```
