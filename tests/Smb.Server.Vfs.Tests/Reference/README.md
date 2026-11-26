# Local share symbolic link fixtures

Copy `links_test.go` into `smb/vfs` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. From that checkout run the following.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortInShareLinkMetadata$' -v ./smb/vfs
```

The C# and Go runners verify link metadata, removal below a directory alias, and the original path used by a listing after an alias rename. The C# VFS runner also checks its restricted share policy and Windows junction handling. Windows must grant the process permission to create test symbolic links.

```sh
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

## Read status and directory operations

Copy `ordinary_operations_test.go` into `smb/vfs` in the pinned checkout. Run the Go test from that checkout and run the managed test from this repository's root. Both commands inherit a zero umask so the test can distinguish a directory requested with mode `0755` from one requested with mode `0777`.

```sh
(umask 000; GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPort(LocalReadAndMkdir|PipeReadStatus)$' -v ./smb/vfs)
(umask 000; dotnet run --project tests/Smb.Server.Vfs.Tests -c Release)
```

The fixtures cover local reads that fill the buffer, reads that return bytes with EOF, zero-length reads and writes, pipe reads before and after close, nonrecursive directory opens, recursive mkdir and removal, and the directory listing after close. They also verify that a partial same-file copy writes the available data before reporting EOF. The managed fixture checks that replacing the original directory with an out-of-share link still denies enumeration and directory creation.

Run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortLocalPartialTimestamps$' -v ./smb/vfs` in the pinned checkout to verify that access-only and creation-only metadata updates retain the filesystem's current mtime. The managed command above also tests the exact handle and listing metadata and the two partial update forms on 64-bit Linux and macOS. [Platform evidence](../../../docs/ordinary-smb-api-behavior.md#macos-evidence)

## Named-pipe reads across Close

Copy `pipe_concurrency_test.go` into `smb/vfs` in the pinned Go checkout. Run the Go fixture from that checkout and the managed fixture from this repository's root.

```sh
GOTOOLCHAIN=go1.26.0 go test -race -count=1 -run '^TestPort(ConcurrentPipeReads|PipeReadAcrossClose)$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

Both fixtures pause an echo callback for the request `[1, 9]`, queue another write, and let `Close` finish before releasing the callback. The active read returns one byte (`1`) for a one-byte buffer and zero bytes for an empty buffer. Both results have no EOF. Reads started after `Close` return zero bytes and EOF for either buffer size, whether the callback is still paused or has returned. Each case invokes the callback once. The managed handle drops the queued write at close and keeps the late response only for the active read.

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

## SRVSVC share capture

Copy `srvsvc_capture_test.go` into `smb/vfs` in the pinned Go checkout. Run the Go fixture from that checkout and the managed fixture from this repository's root.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortSrvsvcShareCapture$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

The Go test prints the complete RPC responses used by the managed fixture for empty shares, an initial entry, and a replacement. Both fixtures cover nil or null, appending to an initially empty collection, and appending and replacing entries within the original capacity. Go continues reading its original array after an append reallocates. The managed fixture also verifies array and array-segment views and checks that `List<T>` and its read-only wrapper see a replacement after growth while retaining the initial count as the limit.

The server suite checks the enumeration response through the default `IPC$` pipe. The managed client's `pinned-csharp` interoperability profile checks that `ListShareNamesAsync` returns an empty name list for the pinned response layout. [Server fixture](../../Smb.Server.Tests/Program.cs) [Client interoperability runner](../../Smb.Client.Tests/README.md)
