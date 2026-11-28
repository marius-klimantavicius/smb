# Local share symbolic link fixtures

Copy `links_test.go` into `smb/vfs` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. From that checkout run the following.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortInShareLinkMetadata$' -v ./smb/vfs
```

The C# and Go runners verify link metadata, recursive directory creation and removal below a directory alias, and the original path used by a listing after an alias rename. Same-file copies through a file alias and through a directory alias update the bytes of the original target. The C# VFS runner also checks its restricted share policy and Windows junction handling. Windows must grant the process permission to create test symbolic links.

On Linux, both runners pause a directory scan after its first link, replace the second link with one pointing at a directory, and remove the third. The scan reports the replacement link's own size and modification time and skips the removed name. The managed runner checks an exact modification time of `1704164645.123456789` for an ordinary UTF-8 link name and for a byte-valued name.

```sh
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

## Read status and directory operations

The standalone `IHandle.ReadWithError` checks use the same local file and pipe cases as `TestPortLocalReadAndMkdir` and `TestPortPipeReadStatus`. Reading a three-byte file from offset one into a three-byte buffer yields two bytes and EOF and preserves the third buffer byte. An idle open pipe yields zero and no error, and a closed pipe yields zero and EOF. The managed server tests also call the public adapter on a custom handle that returns a prefix together with a wrapped storage error. [Local and pipe checks](../VfsTests.cs) · [Custom handle checks](../../Smb.Server.Tests/ServerTests.cs)

Copy `ordinary_operations_test.go` into `smb/vfs` in the pinned checkout. Run the Go test from that checkout and run the managed test from this repository's root. Both commands inherit a zero umask so the test can distinguish a directory requested with mode `0755` from one requested with mode `0777`.

```sh
(umask 000; GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPort(LocalReadAndMkdir|RecursivePathComponents|CopyChunkOverlap|PipeReadStatus|PipeHandlerReplacement|MissingPipeNames|LocalPatternDiagnostic)$' -v ./smb/vfs)
(umask 000; dotnet run --project tests/Smb.Server.Vfs.Tests -c Release)
```

The fixtures cover local reads that fill the buffer, reads that return bytes with EOF, zero-length reads and writes, pipe reads before and after close, quoted names in failed pipe lookups and directory search errors, nonrecursive directory opens, recursive mkdir and removal, and the directory listing after close. They also verify that a partial same-file copy writes the available data before reporting EOF. The managed fixture checks that replacing the original directory with an out-of-share link still denies enumeration and directory creation.

In the sequential echo comparison, both VFS implementations keep the latest pending write. The first read returns `[10]`. After two more writes and a zero-length read, the next reads return `[9, 8]` from the earlier reply and `[7]` from the latest write. The read and write offsets vary throughout the sequence. [Go fixture](ordinary_operations_test.go) · [Managed fixture](../VfsTests.cs)

Replacing a registered pipe handler affects future opens. A write queued on an existing handle still reaches the original handler when a zero-length read triggers it. Subsequent reads consume the returned buffer in order across different offsets and see changes the handler makes to unread bytes. Queued writes copy the caller's input. The original handle's metadata remains available after close.

On Linux, `Mkdir("marker")`, `Mkdir("marker/child")`, `Open("marker/child")`, `Remove("marker/child")` and `CopyChunk("marker/child", 0, 1, length)` report `ENOTDIR` when `marker` is a regular file. Adding another missing component below that file produces the same result and preserves its contents. The managed exception is an `IOException` with HResult 20. Copying zero bytes and copying one byte both open the source and produce the same error. A wholly missing branch can be removed repeatedly, and recursive creation is idempotent. An empty path passed to `Mkdir` creates the configured share root when missing. The managed root guard rejects `Remove("")`. The Go reference fixture verifies its root removal inside a disposable subdirectory.

On Windows, Go's `ENOTDIR` denotes Win32 error 3 (`ERROR_PATH_NOT_FOUND`). Recursive creation at or below a regular file reports that error. The managed VFS exposes it as `DirectoryNotFoundException` with HRESULT `0x80070003`. Removing an absent child under the file succeeds on Windows. Both implementations preserve the regular file's contents. With an unavailable Windows drive, the Go backend reports error 3 for the first missing directory below the drive. The managed regression uses an unassigned local drive letter to check the same path and HRESULT.

`CopyChunk` reads and writes the same file in 65,536-byte blocks. In the forward-overlap fixture, the second read picks up three bytes the first write replaced. Appending from a full block can keep copying the newly appended bytes. A short read writes the available bytes and immediately returns EOF, including when that write extends the file. The fixtures check the complete bytes through an already open handle and a fresh disk read. A zero-length copy still opens the file for reading and writing. A missing file reports a missing-path error, and a denied write-open takes precedence over both zero length and source EOF.

Go 1.26.0 `os.File.ReadAt` returns the accumulated byte count alongside an error from a later read. The pinned local handle forwards both values. Its same-file copy writes that prefix before returning the read error, and a destination write error takes precedence. [Go `ReadAt`](https://github.com/golang/go/blob/go1.26.0/src/os/file.go#L148-L172) · [Pinned local copy](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L131-L169) · [Pinned local handle](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L217-L219)

The managed fixture reads two bytes from an ordinary temporary file and scripts an `IOException` on the next read. It checks `IHandle.Read` for the count and original cause in `HandleIoException`, the two prefix bytes and untouched buffer tail, and `CopyChunk` for the exact disk bytes and original exception. The same copy with a negative destination offset reports the destination error after a positive source count. With zero source progress, the read error is returned directly. Run the managed fixture with the ordinary read and copy controls using `dotnet run --project tests/Smb.Server.Vfs.Tests -c Release -- --check-local-partial-read`. [Managed fixture](../VfsTests.cs)

The focused managed run passed offline on Linux x64 with .NET SDK 10.0.114. The existing `TestPortLocalReadAndMkdir` and `TestPortCopyChunkOverlap` controls passed against the pinned server with Go 1.26.0. [Go controls](ordinary_operations_test.go)

Run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortLocalPartialTimestamps$' -v ./smb/vfs` in the pinned checkout to verify that access-only and creation-only metadata updates retain the filesystem's current mtime. The managed command above also tests the exact handle and listing metadata and the two partial update forms on 64-bit Linux and macOS. [Platform evidence](../../../docs/ordinary-smb-api-behavior.md#macos-evidence)

## Append-mode writes to local files

A public VFS comparison at managed revision `fc5eb8f` and pinned Go `d07dc723` ran 28 opens and 414 positional writes on each of Linux ext4 and Windows Server 2022 NTFS. It varied the disposition, append flag, initial file existence, offset, empty or nonempty write buffer, and whether the handle had been closed. Both implementations produced the same normalized outcomes, write counts, and on-disk bytes after each call on each platform.

| Disposition with Append | Observed behavior |
| --- | --- |
| Open, OpenIf, or an unrecognized disposition | Opening creates a missing file and preserves existing contents. Every positional write reports the append-specific error, including a zero-byte write, a negative offset, and a write after close. |
| Create or Supersede | The disposition ignores Append. Where opening succeeds, nonempty positional writes are rejected on Linux because the descriptor is read-only. Windows accepts those writes. |
| Overwrite or OverwriteIf | The disposition ignores Append. Writes land at the requested offsets and gaps read back as zeros. |

For handles whose disposition ignores Append, a write after close checks a negative offset first. With a valid offset, an empty write returns zero and a nonempty write reports a closed handle with operation `write` and the original path. The normalized result files matched byte for byte between implementations. Their SHA-256 digests were `2df16da41cd04e0f226b45f3525c46f233dd6f671e89404853a1a8c2905fbed2` on Linux and `afa5165d2b5fa4f41758c36ed8f9c6165cdd31b37e3f9859c0b268979413f556` on Windows. [Managed VFS checks](../VfsTests.cs)

## Pipe transaction buffer ownership

Run the standalone pipe cases with `ordinary_operations_test.go` in the pinned checkout and the existing managed VFS runner.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortPipe(BufferedRequestPresence|HandlerReplacement|InputOwnership|ReadStatus|ResponsePresence)$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

For direct transactions, pinned Go passes nil to the callback for both empty and nil request slices. `RegisterNullable` makes both equivalent spans produce null in C#. With either managed registration method, the echo callback receives a private copy of nonempty input, and its reply shares the callback's storage. A repeated transaction gets a fresh copy. Go's `ProcessPipe` and managed `ProcessPipeOrNull` preserve the handler's nil and explicitly empty replies. Managed `ProcessPipe` converts a null reply to an empty array. [Pinned Go transaction](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/pipe.go#L122-L127) · [Go fixture](ordinary_operations_test.go) · [Managed fixture](../VfsTests.cs)

For buffered Write/Read, pinned Go and `RegisterNullable` both supply nil or null to the callback for an empty write on a fresh or consumed buffer. An empty write that replaces pending nonempty data supplies a present, zero-length request. An idle read calls no handler. The buffered echo test changes an unread reply byte through the callback's retained request and observes it on the next read. Managed `Register` always supplies a non-null array. Replacing a registration in either direction between `Register` and `RegisterNullable` selects the new callback on subsequent opens, and existing handles continue calling the handler captured at open. [Pinned Go buffered pipe](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/pipe.go#L70-L104) · [Go fixture](ordinary_operations_test.go) · [Managed fixture](../VfsTests.cs)

On Linux, all five pinned Go pipe cases and all nine managed SMB Release suites passed. The pinned Go concurrent-read and close cases also passed with the race detector.

## Local SET_INFO timestamp boundaries

Copy `set_info_boundaries*_test.go` and `set-info-boundaries.txt` into `smb/vfs` in the pinned Go checkout. Run the Go test from that checkout and the managed test from this repository's root.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortLocalSetInfoBoundaries$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

For Windows, use the cross-compile and publish commands below. Stage `set-info-boundaries.txt` alongside `vfs.test.exe` and run that executable from the fixture's directory with `'-test.v' '-test.run=^TestPortLocalSetInfoBoundaries$'`. The managed publish includes its own copy of the fixture.

Each vector gives the request instant and the pinned Go results for 64-bit Linux and Windows as seconds and nanoseconds from the Unix epoch. An `omit` pair preserves the corresponding disk time. Both fixtures test access-only and write-only requests on an open file and directory. They compare handle `Stat` with timestamps read independently from the filesystem. The current managed fixture takes the request instants from the vectors and checks them at the local filesystem's range and precision. It runs every case through `FiletimeTimestamp` and every 100 ns-aligned case through `DateTimeOffset`. [Vectors](set-info-boundaries.txt)

Go's zero time preserves the corresponding disk timestamp. An absent field uses the open handle's previous mtime when the other field triggers a timestamp update. The Unix epoch is an explicit timestamp. Go 1.26.0 converts through signed `time.UnixNano()`, whose boundary instants are `1677-09-21T00:12:43.145224192Z` and `2262-04-11T23:47:16.854775807Z`. In the historical vectors, the 1650 and 2500 dates wrap to 2234 and 1915, respectively. The current managed backend passes seconds and nanoseconds separately. [Pinned Go backend](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L234-L257) · [Go 1.26.0 Chtimes](https://github.com/golang/go/blob/go1.26.0/src/os/file_posix.go#L172-L198)

At managed baseline `d30d6d0`, `DateTimeOffset` requests for 1650 and 2500 reached the ext4 range limits and set the requested years on Windows Server 2022 NTFS. An exact `-1 ns` request set the Unix epoch on that Windows baseline.

The pinned Go fixture and managed Release VFS suite passed on x64 Linux ext4 and on NTFS in Windows Server 2022 build 20348.587 and Server 2025 build 26100.32230. The ext4 test volume clamped the minimum rollover instant to `1901-12-13T20:45:52Z`. The NTFS tests stored it as `1677-09-21T00:12:43.1452242Z`. Go's Windows path truncates signed Unix nanoseconds toward zero to 100 ns. A signed remainder of `-1` nanosecond within a second matches the Windows omit marker before truncation. Linux can retain sub-tick mtime in the exact `Stat` field. The managed filesystem checks through `DateTime` have 100 ns precision. These boundary fixtures cover 64-bit Linux and Windows, with native macOS and other filesystem behavior unverified. [Go Windows timestamp syscall](https://github.com/golang/go/blob/go1.26.0/src/syscall/syscall_windows.go#L726-L752) · [Go Windows timespec](https://github.com/golang/go/blob/go1.26.0/src/syscall/syscall_windows.go#L1179-L1185) · [Go Windows FILETIME conversion](https://github.com/golang/go/blob/go1.26.0/src/syscall/types_windows.go#L399-L407)

## Closed local handles

Copy `local_closed_handle_test.go` into `smb/vfs` in the pinned Go checkout. Run the Go command from that checkout and the managed commands from this repository's root.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortLocalClosedHandle$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
dotnet run --project tests/Smb.Server.Tests -c Release
```

The fixtures verify operation, original path and closed reason after explicit close, including cases where the original path is missing or has been replaced. They compare the disposed results with open-file EOF, missing-path metadata errors and negative offsets, and read fresh data and metadata by path between calls. For Windows, use the cross-compile and self-contained publish commands below, with `'-test.run=^TestPortLocalClosedHandle$'` for the Go executable. [Comparison and results](../../../docs/ordinary-smb-api-behavior.md#closed-local-handles)

## Linux positional I/O on directory handles

Copy `local_directory_io_linux_test.go` into `smb/vfs` in the pinned checkout. Run the Go command there and the managed command from this repository's root.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -race -run '^TestPortLinuxLocalDirectoryIO$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release -- --check-linux-directory-io
```

On Linux x64 ext4, both fixtures opened `parent/./directory` in a temporary share and repeated the same requests after close. No request transferred bytes or modified the buffer.

| Request | Result |
| --- | --- |
| Negative offset with either buffer size | `readat` or `writeat` reports a negative offset and the absolute opening path before buffer length or disposal is checked. The managed exception remains an `ArgumentOutOfRangeException` for `offset`. |
| Empty buffer and nonnegative offset | Success with zero bytes, before the handle's closed state is checked. |
| Open handle at offset zero with two bytes | `read` reports `EISDIR` (21) and `write` reports `EBADF` (9), both with the absolute opening path. |
| Open handle at the largest signed offset with two bytes | `read` reports `EINVAL` (22) and `write` still reports `EBADF` (9). |
| Closed handle at a nonnegative offset with two bytes | `read` or `write` reports the closed handle and opening path. The error has no native code. |

On managed baseline `e0eceee`, a nonempty read at offset zero threw a generic `IOException` and the write threw `UnauthorizedAccessException`. Both errors omitted the native code and opening path. The managed fixture checks the native errno in `IOException.HResult` and the operation and path in its message. The write result exposes zero bytes alongside that exception. [Go fixture](local_directory_io_linux_test.go) · [Managed fixture](../LinuxDirectoryIo.cs)

## Windows positional I/O on directory handles

On native Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230), pinned Go `d07dc723` (Go 1.26.0) and managed `10b4857` (.NET SDK 10.0.114, self-contained .NET 10.0.14) matched in all 32 cases per guest. Each fixture opened `parent/./directory` on its NTFS temporary volume and called the public backend with empty and two-byte buffers at offsets −1, zero, one, and the maximum signed 64-bit offset before and after close. Every result reported zero bytes and preserved the buffer.

| Request | Result |
| --- | --- |
| Negative offset with either buffer size, before or after close | `readat` or `writeat` reports a negative offset and the absolute normalized opening path. The managed API returns an `ArgumentOutOfRangeException` for `offset` with those details. |
| Empty buffer and nonnegative offset, before or after close | Success with zero bytes. |
| Open handle with a nonempty buffer at any tested nonnegative offset | `read` reports Win32 `ERROR_INVALID_FUNCTION` (1) and `write` reports `ERROR_ACCESS_DENIED` (5), with the absolute opening path. The corresponding managed HRESULTs are `0x80070001` on `IOException` and `0x80070005` on `UnauthorizedAccessException`. |
| Closed handle with a nonempty buffer at any tested nonnegative offset | `read` or `write` reports the opening path and the closed reason. Go reports `os.ErrClosed` and managed reports `LocalHandleClosedException` with a null `NativeErrorCode`. |

Managed baseline `b161bc7` already matched the empty-buffer and closed-handle cases at nonnegative offsets. Its negative-offset errors omitted the operation and path. Its open nonempty read returned a generic `IOException` (`0x80131620`) and its write returned `UnauthorizedAccessException` (`0x80070005`), both without the operation or path. The fix uses positional I/O on the original directory descriptor and carries the native results and opening path through `ReadWithError` and `WriteWithResult`. The complete managed Release VFS suite passed on both private guests. Both focused fixtures also passed on each guest with the fix applied to `357429a`, which includes the independent partial-file-read changes. The existing Linux directory fixtures passed on the fix.

Both private guests shut down and their overlays and the private firmware copy were discarded. Backing disk and original firmware metadata matched before and after the runs.

Copy `local_directory_io_windows_test.go` into `smb/vfs` in the pinned checkout. Run the Go command there and the managed command from this repository's root on NTFS.

```powershell
go test -count=1 -run '^TestPortWindowsLocalDirectoryIO$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release -- --check-windows-directory-io
```

For the private-guest procedure below, select `'-test.run=^TestPortWindowsLocalDirectoryIO$'` for the Go executable and pass `--check-windows-directory-io` to the managed executable. [Go fixture](local_directory_io_windows_test.go) · [Managed fixture](../WindowsDirectoryIo.cs) · [Private Windows guest procedure](../../../docs/interop/windows-native.md#reproduce-the-recheck)

## Windows file and directory metadata

Copy `local_metadata_windows_test.go` into `smb/vfs` in the pinned checkout. Run the first command in that checkout on an NTFS volume with Go 1.26.0. Run the second from the managed repository with .NET 10.

```powershell
go test -count=1 -run '^TestPortWindowsLocalMetadata$' -v ./smb/vfs
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

For a disposable Windows guest, cross-compile the Go test executable with `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=go1.26.0 go test -c -o vfs.test.exe ./smb/vfs`. Publish the managed runner with `dotnet publish tests/Smb.Server.Vfs.Tests -c Release -r win-x64 --self-contained true -o vfs-win`. Boot a private cold overlay of an inactive Windows disk, stage the Go executable and the entire managed publish directory, and run `vfs.test.exe '-test.v' '-test.run=^TestPortWindowsLocalMetadata$'` and `Smb.Server.Vfs.Tests.exe`. Both fixtures create entries under the guest's temporary directory. [Windows overlay procedure](../../../docs/interop/windows-native.md)

The fixtures write five bytes to a file and truncate it to four, then compare it and an empty directory. The initial mtime is `2024-01-02T03:04:05.1234567Z`. Access-only and creation-only requests preserve it, and creation-only copies it to the on-disk access time. The write-only request truncates the signed pre-epoch timestamp toward zero to `1969-12-31T23:59:59.1234568Z` and sets the on-disk access time to the previous mtime. The explicit pair sets both times, and the change-only and empty requests preserve them. Go and C# project mtime into creation, access, and write time in both handle stat and listings. The native creation time stays at its initial value. Attribute bit `0x02` sets native read-only while preserving the system flag, and the attribute value returned by the VFS stays zero.

Windows Server 2022 build 20348.587 and Windows Server 2025 build 26100.32230 both passed the Go reference and managed Release VFS suites on NTFS. The baseline with the VFS code from `a843130` left the exact timestamp fields empty when enumerating the file. After fixing that projection, the directory's access-only `SetInfo` still failed with an access-denied error because the Windows file timestamp setters require a file path. The backend now uses the directory timestamp setters for directory handles. Windows listing metadata still comes from the existing directory records. Both overlays were discarded after shutdown. The managed Release VFS suite and pinned Go VFS fixtures also passed on Linux x64 ext4.

### Windows local timestamp offsets at `ac2a410`

Windows Server 2022 build 20348.587 matched pinned Go (`d07dc723`, Go 1.26.0) and C# (`ac2a410`, .NET SDK 10.0.114) on NTFS in `Eastern Standard Time`. A temporary probe read both NTFS files through handle `Stat` and directory listing while the private guest clock sampled January and July. Both runtimes projected mtime into `CreationTime`, `LastAccess`, and `LastWrite`, with matching FILETIME at 100 ns precision.

| NTFS mtime (UTC) | Public offset in both guest clock samples | FILETIME |
| --- | --- | --- |
| `2024-01-15T12:00:00.1234567Z` | `−05:00` | `133497936001234567` |
| `2024-07-15T12:00:00.7654321Z` | `−04:00` | `133655184007654321` |

Disk `ChangeTime` followed the guest clock at `−05:00` in January and `−04:00` in July. All four named-pipe timestamps and all four memory-host timestamps at creation and after a write used the same current offsets. The memory write replaced an explicit prior mtime in both runtimes. Only the private overlay used the test clock and time zone. The harness restored both settings before shutdown, and the overlay was discarded.

The ordinary NTLMv2 metadata fixture verified SMB 3.0.2 signatures and identical FILETIME in file and directory `QUERY_INFO` replies from both servers. The January file and directory values were `133487246450000000` and `133486382450000000`. With the fixture dates moved to July, the values were `133644494450000000` and `133643630450000000`. Both servers passed all seven Windows `SET_INFO` vectors, and the Go VFS and memory reference cases and managed Release VFS and host suites passed. [Signed metadata fixture](../../Smb.Server.Tests/StandaloneInformation.cs) · [Go replay](../../Smb.Server.Tests/Reference/file_compounds_test.go) · [Windows vectors](../../Smb.Server.Tests/Reference/set-info-timestamps-windows.txt)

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
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortDirectory(EntryMetadataTiming|EnumerationPathErrors)$' -v ./smb/vfs
```

The fixture starts a listing of three one-byte files. After the first result it grows `b` to three bytes, removes `c`, and creates the four-byte `d`. Both the Go and managed fixtures enumerate the same listing again after the first pass completes.

| Platform | First pass, name and size | Second pass, name and size |
| --- | --- | --- |
| Linux ext4 | `a:1 b:3` | `a:1 b:3 d:4` |
| Windows Server 2022 NTFS | `a:1 b:1 c:1` | `a:1 b:3 d:4` |

Go sorts the names before yielding any results. On Linux ext4, it reads metadata for each normal entry after the name matches and skips failed lookups. Windows supplies metadata with the directory records, so entries from the first pass retain their original sizes and `c` still appears. The managed VFS also checks that a suspended Unix listing ends if the directory is replaced and that an out-of-share link replacement is denied.

`TestPortDirectoryEnumerationPathErrors` in the same fixture reuses a listing while the handle's original path refers to a regular file, is absent, and refers to a new directory. Both servers reported `ENOTDIR`, a missing path, and the new directory's child in that order on Linux. The managed baseline exposed the first two errors as `DirectoryNotFoundException`. The regular-file case now raises `IOException` with HResult 20. In all three cases the open handle continues to identify the original file.

On Linux with `statx`, the managed listing retains native filename bytes when the BCL supplies a name containing U+FFFD. The ext4 fixture creates `e2 82 41`, `水🌲`, literal `��A`, and `ff`, with four distinct file sizes. Pinned Go and the managed backend return the original bytes in that order. The pattern `??A` matches both names displayed as `��A`, while the literal pattern matches only the valid UTF-8 name. With a byte-valued pattern, literal `e2 82 41` and wildcard `2a 82 41` each select only the first entry. A malformed bracket expression containing `ff` quotes that byte as `\xff` in the diagnostic. The managed fixture also modifies the caller’s pattern after obtaining the iterator and checks that enumeration still uses the original bytes. Removing the literal name preserves the remaining order and metadata. A relative link with the byte name `ff 4c` reports the link entry's size. To replay Go, overlay the fixture into the pinned `smb/vfs` package and run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortLinuxDirectoryNameBytes$' ./smb/vfs`. [Go fixture](directory_names_linux_test.go) · [Managed fixture](../LinuxDirectoryNames.cs)

A native Linux i386 probe at `919a0c0` checked the glibc 2.39 `readdir64` record offsets and reopened each of the four SMB disk fixture files by its original name bytes. The pinned Go VFS fixture also passed under `GOARCH=386`. Managed execution covered Linux x64. Darwin x64 and arm64 passed managed publishing and Go cross-compilation. Native APFS execution remains open.

## Native macOS VFS

Run the cases on Intel and Apple silicon with the respective native process architectures. Choose a writable APFS directory, make a disposable scratch directory there, and use its physical path. The local backend rejects symbolic links above the share root, so use `/private/var/...` when macOS reports a temporary path under `/var/...`.

```sh
scratch=$(mktemp -d "$TMPDIR/smb-platform.XXXXXXXX")
export TMPDIR=$(cd "$scratch" && pwd -P)
sw_vers
uname -m
diskutil info "$(df "$TMPDIR" | awk 'END { print $1 }')"
```

From this repository's root, run `dotnet run --project tests/Smb.Server.Vfs.Tests -c Release` or execute the staged self-contained `Smb.Server.Vfs.Tests` apphost for the architecture. In the pinned Go checkout with `ordinary_operations_test.go` and `directory_mutation_test.go` copied into `smb/vfs`, run the following.

```sh
GOTOOLCHAIN=go1.26.0 go env GOHOSTARCH GOARCH
GOTOOLCHAIN=go1.26.0 go test -count=1 -v -run '^TestPort(LocalPartialTimestamps|DirectoryEntryMetadataTiming)$' ./smb/vfs
```

Save both outputs. The managed timestamp check prints process architecture and the stored mtime after verifying preservation across access-only and creation-only updates and agreement between handle stat and the listing. Compare the exact stored mtime to Go for the requested `1704164645.123456789` and record any precision loss. Both runners print names and sizes for the two enumeration passes. The managed directory replacement and ancestor redirection checks also exercise Darwin `fstat` and `fstatat`. [Recheck and outstanding native evidence](../../../docs/interop/smb-platform-0cd490b.md#recheck-at-bc01904)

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

The Go test prints the pinned RPC responses for empty shares, an initial entry, and a replacement. Both fixtures cover nil or null, appending to an initially empty collection, and appending and replacing entries within the original capacity. Go continues reading its original array after an append reallocates. The managed immutable array builder fixture replays the same sequence, including the final edit through the original storage. The default server allocates one fixed array for the IPC entry and registered share names. The managed fixture also verifies array and array-segment views and checks that `List<T>` and its read-only wrapper see a replacement after growth while retaining the initial count as the limit.

The registration-order vector contains `IPC$`, `DATA`, `caf\u00e9`, `data`, `DATA`, and `cafe\u0301`, in that order. The escapes identify the composed and decomposed spellings. Both public client decoders return an empty list from the pinned Go server because it declares zero entries before appending the share records. The managed reply now places the count and buffer pointer in the level-one container, followed by the records and the total count, null resume handle and success result. The managed fixtures check an empty container, the advertised pipe endpoint, and UTF-16LE surrogate pairs in both names and remarks. [Server fixture](../../Smb.Server.Tests/ServerTests.cs) · [NetrShareEnum](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/c4a98e7b-d416-439c-97bd-4d9f52f8ba52)

On a disposable loopback server using NTLMv2 and required SMB 3.0.2 signing, Go `ListSharenames` at `82da9adc` and managed `ListShareNamesAsync` returned `IPC$`, `share` and `共有-📄` in registration order. Samba `smbclient` 4.19.5-Ubuntu also listed all three, with type `IPC` for `IPC$` and `Disk` for each disk share. The Go client mounted `share` and verified the seeded marker bytes. Samba mounted the same share and listed the marker. The separate signed TREE_CONNECT replay at `c62be2b` also mounts a supplementary-character share name and verifies file I/O on it. [Unicode disk share mount replay](../../Smb.Server.Tests/Reference/share_registration_test.go)

`TestPortShareRegistrationSnapshot` registers `first` and `share`. Reading the first share's name replaces the second entry in the caller's array with `other`. The pinned Go server keeps `share` in the tree map and in the default SRVSVC response. The managed baseline returned `STATUS_BAD_NETWORK_NAME` for `share`. After copying registrations before invoking name getters, the managed loopback fixture mounts `share`, rejects `other`, and returns `IPC$`, `first`, and `share` in registration order. [Go registration fixture](../../Smb.Server.Tests/Reference/share_registration_test.go) [Managed loopback fixture](../../Smb.Server.Tests/ServerTests.cs)
