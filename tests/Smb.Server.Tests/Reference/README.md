# Server backend error reference fixture

The [pinned Go test inventory](upstream-tests.md) maps all 40 upstream server-repository tests and 11 benchmarks to the managed assertions, fixtures, and remaining gaps.

Copy `backend_error_test.go` into `smb/server` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and run the following from that checkout.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortBackend(ErrorContinues|CreateStatFailure|MetadataAndRead)$' -v ./smb/server
```

The client observes `STATUS_ACCESS_DENIED` for an application-specific open failure, then successfully opens another file on the same connection. The managed server test also checks a backend read timeout, lazy enumeration failure, and custom pipe exception followed by successful operations. The C# pipe callback can throw an exception, while the Go interface returns only the result bytes.

When Open succeeds and Stat reports a missing file, both servers pass the same live connection context to Open, Stat and cleanup Close. A permission error from Close leaves the CREATE reply at `STATUS_OBJECT_NAME_NOT_FOUND` with body `09 00 00 00 00 00 00 00`. A second CREATE succeeds on the same connection. The managed test also disposes the server while Close is waiting for cancellation and checks that the handle is released. [Managed fixture](../BackendContract.cs)

The wrapped-error replay also reads from an open handle whose backend reports EOF together with a missing-file error. The managed callback wraps both causes and the actual count in `HandleIoException`. READ returns the final two bytes with `STATUS_SUCCESS`, then `STATUS_END_OF_FILE` when there are no bytes. A missing-file error on its own returns `STATUS_OBJECT_NAME_NOT_FOUND` and discards any bytes the backend staged. Run `tests/Smb.Server.Tests/compare-pinned-go.sh /path/to/go-smb-server` to exercise the same requests against both hosts. [Replay](backend_status_test.go)

When a custom backend attempts exclusive creation of an existing file, Go propagates the native `os.OpenFile` error. On Linux, .NET 10's `File.Open(path, FileMode.CreateNew)` throws an `IOException` with `HResult` 17 (`EEXIST`). Managed revision `8a347be` returned `STATUS_ACCESS_DENIED` for that exception. The corrected server matches pinned Go's `STATUS_OBJECT_NAME_COLLISION` for the native exception, a wrapped exception, and a group that also contains a permission error. A group containing a missing-file error takes priority and returns `STATUS_OBJECT_NAME_NOT_FOUND`. [Native CREATE replay](backend_status_test.go)

Native VFS callbacks can also return an OS error code in a `Win32Exception` or an `IOException`. The CREATE fixture checks missing paths, existing names and permission errors, including nested groups. Windows error 53 (network path not found) maps to `STATUS_OBJECT_NAME_NOT_FOUND` on Windows. Linux errno 53 and an unrelated HRESULT with the same low bits as a missing-file error take the ordinary `STATUS_ACCESS_DENIED` fallback. [Custom backend errors](backend_status_test.go)

The WRITE replay checks the full 16-byte success response for short and zero counts. Both servers dispatch an empty WRITE once and return the backend's count without retrying. When the backend stores one byte and reports both EOF and a missing file, WRITE returns `STATUS_OBJECT_NAME_NOT_FOUND` with an eight-byte error body. READ sees the stored byte, and a retry using the same FileId succeeds. A backend that accepts the first byte of `xy` and reports a full volume returns `STATUS_ACCESS_DENIED` with the standard eight-byte error body. After FLUSH, READ returns `ABCDExG.`, and a one-byte retry on the same FileId succeeds. EOF alone returns `STATUS_END_OF_FILE`. Ordinary FLUSH requests return `04 00 00 00` without a backend callback. [WRITE and FLUSH replay](backend_status_test.go)

The metadata and READ fixture wraps a disposable disk file. Both servers send the wrapper's four edited timestamps in CREATE, QUERY_INFO, and CLOSE. A read for eight bytes starting at offset one returns `bc` with a two-byte count. A read at the end of the file and a zero-length read both return `STATUS_END_OF_FILE`. The managed fixture verifies that the server invokes `ReadWithResult` for each request. At managed revision `151cda4`, the inherited exact timestamps took precedence over the wrapper's edits and the server called its count-only method. Run the managed fixture with `dotnet run --project tests/Smb.Server.Tests -c Release`. [Managed fixture](../BackendContract.cs)

The same Go test prints four 60-byte CLOSE bodies, which the managed fixture checks byte for byte. Both servers return the four timestamps and both 64-bit sizes with or without the post-query flag. Request flags `0x0000`, `0x0001`, `0x8000` and `0x8001` produce response flags `0`, `1`, `0` and `1`. The wrapper supplies read-only and hidden attributes (`0x03`) for both handles. The file response reports archive (`0x20`) and size 3. The directory response reports directory (`0x10`) and the wrapper's size of 4,294,967,298. The four reserved bytes are zero in every response.

If a backend creates a file and its initial Stat fails, CREATE returns the Stat error. This also holds when cleanup Close returns a second error. Both servers called Close once, left the backend entry available to a new open and assigned the next successful open the first unused file ID. The delete-on-close flag on the failed request had no effect. [CREATE replay](close_errors_test.go)

The ordinary CLOSE replay injects separate Stat, Close and Remove errors on delete-pending files. On both servers, a successful Stat followed by a failed Close returned the Close error, kept the file readable through its original FileId, and allowed another CLOSE. A failed Stat still invoked Close and suppressed a simultaneous Close error. Successful removal then returned a 60-byte CLOSE body with the requested post-query flag and zero metadata. A Remove error returned `STATUS_ACCESS_DENIED`, retired the FileId, and left the original bytes available to a fresh open. READ and CLOSE on every retired FileId returned `STATUS_INVALID_HANDLE`. A second open observed the backend Close call count throughout each case. [CLOSE replay](close_errors_test.go)

A custom disk backend also attempted nonrecursive removal of a delete-pending directory containing a four-byte marker. On Linux, .NET 10 returned `IOException` with `HResult` 39 (`ENOTEMPTY`). At managed revision `f344fb7`, CLOSE reported `STATUS_ACCESS_DENIED`. The corrected server matches pinned Go's `STATUS_OBJECT_NAME_COLLISION`, followed by `STATUS_INVALID_HANDLE` on a second CLOSE. A fresh open read `seed` from the marker. Removing the marker allowed a fresh delete-on-close to remove the empty directory. [Nonrecursive directory replay](close_errors_test.go)

The same replay at `2c00122` passed against the managed and pinned Go servers on native NTFS on Windows Server 2022 (20348.587) and 2025 (26100.32230). Each reproduced the collision, rejected the retired handle, read back the original marker and removed the directory after it became empty.

## Local-volume ENOSPC

Run the paired replay on Linux with 4 KiB pages, unprivileged user and mount namespaces, Go 1.26.0, and the .NET 10 SDK.

```sh
tests/Smb.Server.Tests/compare-local-volume-enospc.sh
```

The runner verifies and extracts the pinned go-smb-server archive and builds both implementations before mounting scratch space. It creates a fresh 1 MiB tmpfs in a private mount namespace for each of the four runs. After verifying all 256 pages are free, it writes a 254-page filler. A successful 4,096-byte seed WRITE to `data` leaves one page of free space. An 8,192-byte WRITE at offset 4,096 crosses the capacity boundary. A second WRITE of the remaining page at offset 8,192 runs against the full volume. Removing the filler lets that exact request succeed on the original handle. The seed, first payload page and second payload page use distinct repeated bytes (`53`, `61`, `62` in hex). [Runner](../compare-local-volume-enospc.sh) · [Pinned Go replay](local_volume_enospc_linux_test.go) · [Managed direct replay](../../Smb.Server.Vfs.Tests/LocalVolumeEnospc.cs)

Observed on Linux x64 `6.8.0-138-generic` with pinned go-smb-server `d07dc723`, Go `1.26.0`, and managed `a046c1c` with SDK `10.0.114` and runtime `10.0.14`.

| WRITE | Go public `vfs.Handle.Write` | Managed public `IHandle.Write` | Stored bytes on both |
| --- | --- | --- | --- |
| 8,192 bytes at offset 4,096 with one page free | Count 0, `*os.PathError` with operation `write` and `errors.Is(err, syscall.ENOSPC)` | `System.IO.IOException`, `HResult` 28, count unavailable | 8,192 bytes, seed plus the first 4,096 bytes of the request |
| 4,096 bytes at offset 8,192 with zero pages free | Count 0, same error | Same exception and HResult, count unavailable | 8,192 bytes, byte-for-byte identical to the prior readback |
| Retry at offset 8,192 after removing the filler | Count 4,096, nil error | Count 4,096 | 12,288 bytes, all three pages verified |

The managed direct replay now calls the public `WriteWithResult` extension. It checks a zero count with `IOException` (errno 28) on each failed write and 4,096 with a null error on retry.

At `8f99ea7`, both direct backends also copied two bytes to the first unallocated page while the volume was full. With the source one byte before EOF, writing that byte returned `ENOSPC`. Starting the source exactly at EOF returned EOF. Each case preserved all 8,192 bytes. This check uses the operating system for both reads and writes.

The Go count represents the value returned by `os.File.WriteAt`, which checks the error from its internal positional write before adding that call's count. Both runs verified the completed prefix through handle `Stat` and a separate disk read. [Pinned local backend](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L221-L223) · [Go 1.26.0 `WriteAt`](https://github.com/golang/go/blob/go1.26.0/src/os/file.go#L239-L261)

On loopback SMB 3.0.2, both LocalBackend shares returned `STATUS_ACCESS_DENIED` (`0xc0000022`) and the eight-byte error body `09 00 00 00 00 00 00 00` for both failed WRITEs. That body has no WRITE count field. READ on the same FileId and the backing file both returned the exact 8,192 bytes after each failed WRITE. The retry returned `STATUS_SUCCESS` with WRITE count 4,096. READ and the backing file then returned all 12,288 bytes. [SMB replay](local_volume_enospc_linux_test.go)

## Linux file-size-limit WRITE

Run the paired SMB 3.0.2 replay on Linux with `prlimit`, Go 1.26.0, and the .NET 10 SDK.

```sh
tests/Smb.Server.Tests/compare-local-volume-enospc.sh --file-size-limit
```

The runner creates a fresh local share and disposable process for each server. Each server has a 1,024-byte `RLIMIT_FSIZE` and ignores `SIGXFSZ` so a write at the boundary returns `EFBIG`. The managed limit takes effect after CoreCLR starts and before the client connects. [Runner](../compare-local-volume-enospc.sh)

On Linux x64 `6.8.0-138-generic`, pinned Go `d07dc723` and managed `5328f22` with .NET runtime `10.0.14` both returned `STATUS_ACCESS_DENIED` (`0xc0000022`) with error body `09 00 00 00 00 00 00 00` for a five-byte WRITE at offset 1,021 and a two-byte WRITE at offset 1,024. The first request stored `abc` after the `seed` bytes and a zero-filled gap. The second preserved all 1,024 bytes. A retry of `de` at offset 1,022 on the original FileId returned `STATUS_SUCCESS` with WRITE count 2, changing the final three bytes to `ade`. The fixture verified each full file image through SMB READ and a separate disk read, then closed the original FileId. [SMB replay](local_volume_enospc_linux_test.go)

The direct VFS comparison also checked the error seen by the caller. Both implementations reported `write <opening path>: file too large` for a failed write or copy and `truncate <opening path>: file too large` for a rejected length change. A copy opened through an in-share symbolic link reported the link's name. The managed `IOException.HResult` was 27 in all three cases. [Managed regression](../../Smb.Server.Vfs.Tests/CopyChunkFileSizeLimit.cs)

## Listener and logging

Copy `listener_logging_test.go` into `smb/server` in the pinned checkout and run:

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPort(DefaultListener|Listener)Logging$' -v ./smb/server
```

The default Go fixture starts and stops the public server in a subprocess on `127.0.0.1:0`. After one clean TCP disconnect, stderr contains exactly one timestamped INFO record with the bound address. The structured fixture checks a TCP service name and verifies the message, level, and fields for the startup record, clean disconnect, and existing frame diagnostics. It uses a custom process default at Info and `WithLogger` at Debug.

From this repository, run `dotnet run --project tests/Smb.Server.Tests -c Release` and `dotnet run --project tests/Smb.Host.Tests -c Release`. The managed server checks the default stderr line across a normal start and stop, listener rebinding, `TraceSource` filtering, callback-only output, and both explicit options together. The host test checks that each of the eight modes writes exactly one startup line to stderr on an ephemeral loopback port.

On the tested Linux host, the default Go resolver and the managed resolver both recognized `HTTP`, its local alias `WWW`, and `Microsoft-DS`. Both accepted leading ASCII whitespace before `0` and rejected a trailing space. Go with `GODEBUG=netdns=go` rejected leading whitespace. The system Go resolver accepted the legacy wildcard spelling `0:0` and wrapped the out-of-range port in `127.0.0.1: 65536`. The managed listener rejects both spellings.

On Linux, both servers rebound the same IPv4 loopback port after `Shutdown`. The first serving call reported a closed listener, and the original TCP connection processed SMB NEGOTIATE before and after the rebind.

### Cancellation before startup

Copy `listener_cancellation_test.go` and `listener_logging_test.go` into `smb/server` in the pinned Go checkout and run:

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^Test(PortListener(AlreadyCanceled|Logging)|ShutdownClosesListener)$' -v ./smb/server
```

On Linux with Go 1.26.0, a pre-canceled context still produced a startup record for `127.0.0.1:0` and `localhost:0`, returned `nil`, and released the logged port for immediate rebinding. An occupied loopback port returned `EADDRINUSE`, and `127.0.0.1` without a port returned an address error. Releasing the occupied port allowed the same server to bind and clean up on retry. [Pinned listener](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/server.go#L111-L144)

The managed baseline completed successfully with no startup record for the ephemeral loopback, occupied-port, and malformed-address cases. The Release suite passed on Linux with .NET SDK 10.0.114 after the fix. It checks successful startup logging and cleanup, address and DNS failures, occupied-port retries through both `Address` and `EndPoint`, the concurrent-start guard, and restart after cancellation or `Shutdown`. An established SMB connection still answers an echo after listener-only shutdown and a pre-canceled restart. Run the suite from the repository root with `dotnet run --project tests/Smb.Server.Tests/Smb.Server.Tests.csproj --configuration Release`.

## SET_INFO timestamps

Copy `set_info_timestamps_test.go` into `smb/server` in the same pinned Go checkout and run:

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortSetInfoTimestamps$' -v ./smb/server
```

The historical `PORT_TIMESTAMP` rows contain the case name, input FILETIME, callback Unix seconds and nanoseconds, disk Unix seconds and nanoseconds, and the FILETIME sent back by QUERY_INFO. They record the pinned Go server's unsigned epoch subtraction and Unix nanosecond rollover. The Linux fixture was recorded on ext4, which clamped January 1900 to Unix second −2147483648. The Windows fixture produced identical results on Server 2022 and Server 2025.

The current managed regression requires SMB signing and writes `1965-01-02T03:04:05.1234567Z` to a regular file through SET_INFO. It checks the exact callback and signed reply, reads mtime independently through the local filesystem, and checks QUERY_INFO. The test uses a second local file to measure storage limits for 1900 and 2500. [Managed regression](../SetInfoTimestamps.cs)

## SET_INFO end of file

Writing `abcdef` at offset 0 and `xy` at offset 8 produces a 10-byte file with two zero bytes in the gap. SET_INFO shrinks it to `abc`. A request to grow it to eight bytes succeeds on disk with five zero bytes and succeeds in memory with the size still at three. A write at offset 9 then extends the file to 10 bytes with six zero bytes between `abc` and the new byte, including where the truncated data used to be. The final SET_INFO truncates it to zero. The default comparison checks WRITE counts, READ bytes and EOF, and the allocation size and end of file reported by QUERY_INFO and post-query CLOSE on pinned Go and the managed server. [Disk and memory replay](set_info_end_of_file_test.go)

## Locking and oplocks

The SMB 3.0.2 comparison at `bc01904` verified signed oplock acknowledgements and encrypted oplock breaks and change notifications under the corresponding required-protection policies. The managed server also canceled outstanding watches on handle, tree and session teardown. Go kept them pending. [Managed notifications](../../../src/Smb.Server/ServerNotifications.cs) · [Managed session policy](../../../docs/server-auth-api.md)

Run the same SMB 3.0.2 fixture against the pinned Go checkout and the managed server on disposable loopback disk shares.

```sh
tests/Smb.Server.Tests/compare-pinned-go.sh /path/to/pinned/go-smb-server --locking-only
```

Both servers gave repeated opens distinct FileIds. The first received an exclusive oplock (`0x08`) and the second received level none. The unsolicited packets had matching session IDs, async IDs and FileIds. Both sent the body prefix `01 00 18 00 01 00 00 00`, then accepted a 24-byte acknowledgment carrying the original FileId and level II. Both ACK responses contained `18 00` followed by 22 zero bytes. These observations record the pinned notification and response formats. [Fixture](locking_workflows_test.go) · [MS-SMB2 notification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/90d23bb5-cbda-410e-a5c2-ca53674656c9) · [MS-SMB2 response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/b43b5ee5-da3e-4d73-86ab-dcac3b354301)

Both workflows verify overlapping shared locks, exclusive contention, adjacent ranges, and successful two-element lock and unlock requests. They set their wire layout and lifecycle expectations explicitly.

| Behavior | Pinned Go | Managed |
| --- | --- | --- |
| Standard LOCK elements at body offset 24 | Single- and multi-element requests return `STATUS_INVALID_PARAMETER`. The historical workflow uses offset 48. | Both request sizes succeed. |
| Fail-immediately contention | `STATUS_LOCK_CONFLICT` | `STATUS_LOCK_NOT_GRANTED` |
| Second acquisition in a three-element request conflicts | The first range remains acquired. | The first range is available to another open. |
| Failed multi-unlock | The Go replay records successful ordered unlocks. | Unlocking a range the requesting open does not own returns `STATUS_RANGE_NOT_LOCKED` and the earlier range remains held. |
| CLOSE and reopen on the same tree | The range survives both CLOSE and reopen. An explicit unlock on the reopened handle clears it. | Closing the owner releases its ranges. Other opens' ranges survive until those opens unlock or close. |
| Separate trees, including one with the same numeric TreeId in another session | Each tree can acquire the same range. | Each tree can acquire the same range while an open in the original tree holds it. |

CLOSE permits a fresh oplock grant on both hosts. Managed multi-unlock requests use the same all-or-nothing policy as managed lock requests. MS-SMB2 specifies retaining completed unlocks on a later unlock failure. [MS-SMB2 LOCK layout](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/6178b960-48b6-4999-b589-669f88e9017d) · [Lock processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/670c7eda-e683-4923-9477-414303959613) · [Unlock processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/79eb3c91-563b-4d48-a51c-0974f9d144f8) · [MS-FSA CLOSE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/d142c93a-72bc-4b05-9d96-8e00371c3308)

The first workflow header difference was the signing bit in the guest CREATE response. Go sent flags `0x09` and the managed server sent `0x01`. The guest ACK responses used the same respective flags. The two guest authenticators supplied no session key. Go derived a signing key from the empty input, and managed signing required a session key. An additional paired NTLMv2 loopback probe checked both CREATE signatures and the ACK signature. The signed replies used flags `0x09` on both servers. With encryption required, both ACKs arrived as SMB transforms (`0xfd`). The break itself arrived as a transform on the managed host and as plaintext (`0xfe`) on Go. The managed Release suite verifies the signature on the break, its ACK, and the LOCK success and contention replies. It also exercises I/O through two opens while an exclusive or shared range is held. [Pinned session setup](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/dispatch.go#L157-L197) · [Managed signing control](../Program.cs) · [libsmb2 signed workflow](../../../docs/interop/Linux/signed-byte-range-locks.md)

## Directory change notifications

The pinned Go NTLMv2 disk-share replay moves a file between two watched directories and checks the old-name removal and new-name addition. A timestamp-only SET_INFO leaves the watches pending. Extending the file fires the size watch, and adding a file fires a watch even with a zero filter. The replay checks the raw final event bytes, message and async IDs, session and credit. On the optional-signing session, the pinned server sends an unsigned final notification even for a signed request. [Authenticated disk-share fixture](../LocalChangeNotifications.cs)

Copy `change_notify_test.go` into `smb/server` in the pinned Go checkout and run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortNotifyDirectoryChanges$' -v ./smb/server`. It starts a local reference server and uses a temporary directory for each case. The fixture checks asynchronous status, IDs, credits, filter behavior, and the exact final body for output buffers above, at, and below one record's size. It also logs delivery time from subscription.

The rename cases use the same directory handle for two consecutive watches. Renaming `a🌲` to `z` yields the addition of `z` followed by the removal of `a🌲` in a 30-byte buffer. With 29 bytes, only the 14-byte addition fits. In both cases, rearming the watch and deleting `z` returns its removal as the sole event. [Fixture](change_notify_test.go)

Copy `change_notify_batches_test.go` into the same package to check mixed batches, raw filename bytes and first-record frequencies.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortChangeNotify(Batches|FirstRecordBias|RawNames)$' -v ./smb/server
```

When the backend renames the single-byte filename `FF` to `FE`, the pinned server reports an addition followed by a removal. Both records encode the name as U+FFFD (`FD FF` on the wire), for a raw body of 28 bytes. The pinned codec vectors also record the raw layout. [Go fixture](change_notify_batches_test.go) · [Codec vectors](codec-buffers.tsv)

The bias fixture measures 100,000 fresh snapshots at both nine and fifteen entries with room for one record. On linux/amd64, the first inserted name appeared first in about 31% and 16% of trials, respectively. Individual orders vary with the map hash and iterator offsets. Managed baseline `c62be2b` compared those distributions within a sampling tolerance and checked membership after table splits.

The comparison runner uses `--check-change-notifications` for the managed server. The managed fixture decodes the SMB2 response wrapper and follows the aligned record offsets. It checks both raw byte-valued names as separate records in a 32-byte output buffer and verifies supplementary Unicode in a signed NTLMv2 disk-share replay. A zero completion filter stays pending. File-name and directory-name watches select their corresponding entry types, and size and last-write watches detect changes to existing entries. A batch that exceeds the requested length returns `STATUS_NOTIFY_ENUM_DIR` with an empty output buffer. Cancellation completes the original watch with an SMB2 error body. [Managed batch fixture](../ChangeNotifyBatches.cs) · [Signed disk-share fixture](../LocalChangeNotifications.cs) · [MS-SMB2 change-notify processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/05869c32-39f0-4726-afc9-671b76ae5ca7)

## Rename and delete-on-close on Unix

The disk fixture compares READ, SET_INFO, QUERY_INFO and CLOSE on one file ID before and after a rename. Both servers retain the original open path for subsequent renames and delete-on-close. The file ID still reads the original bytes at the new location. A same-name rename at the old, now absent path returns `STATUS_OBJECT_NAME_NOT_FOUND` for either replace setting. CLOSE leaves the renamed file in place. The controls check deletion without a rename and clearing the delete-pending flag before CLOSE. [Fixture](rename_open_test.go)

On Linux, the fixture also moves the containing directory while its file is open for delete-on-close. The open file ID still reads the original bytes. If the parent path stays absent, CLOSE succeeds. If a regular file replaces the directory at that path, CLOSE returns `STATUS_ACCESS_DENIED`. Managed `65da1b1` returned success for the replacement case. Go and the corrected server both retire the file ID and preserve the moved entry and replacement file.

## Regular-file CREATE dispositions

The disk fixture opens an existing file and an absent file with each of the six dispositions. It checks the CREATE status, action, allocation size and end of file, then appends a byte on the returned handle, closes it and compares the file contents. On both platforms the pinned disk backend returns `STATUS_OBJECT_NAME_NOT_FOUND` for `FILE_OPEN_IF` on a missing file. For `FILE_OVERWRITE`, it creates or truncates the file and reports `FILE_OPENED`. The parent-component checks repeat all six dispositions with and without `FILE_DIRECTORY_FILE`. On Linux, opening below a regular file returns `STATUS_ACCESS_DENIED`, and opening below a missing directory returns `STATUS_OBJECT_NAME_NOT_FOUND`. On native Windows Server 2022 and 2025 NTFS, both servers returned `STATUS_OBJECT_NAME_NOT_FOUND` in all 24 cases and preserved the original file. [Fixture](create_dispositions_test.go)

All 12 cases passed against the Go and managed servers on Linux x64 and against both Windows x64 server binaries under Wine. The Windows binaries permitted WRITE on handles returned by `FILE_CREATE` and `FILE_SUPERSEDE`. The Linux binaries returned `STATUS_ACCESS_DENIED` for WRITE on those handles. A separate Linux test ran with umask `0400`. The initial handle remained readable for both dispositions, even though the new file lacked the owner-read mode bit.

To replay against Go, place `create_dispositions_test.go` and `directory_pages_test.go` in the pinned checkout's `smb/server` package, then run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortCreateDispositions$' -v ./smb/server`. The repository's `compare-pinned-go.sh` repeats the same requests against the managed host.

On native NTFS, the Go server and managed `960d2ef` each passed all 12 cases on Windows Server 2022 (20348.587) and 2025 (26100.32230). On both guests the same fixture passed nine cases against the managed server assembly at `aac1705`. Its three failures were WRITE on a newly created file with `FILE_CREATE`, and WRITE after `FILE_SUPERSEDE` on both existing and absent files. Each returned `STATUS_ACCESS_DENIED`. The fix at `dd9b17e` passed all three on both guests. All 21 managed VFS checks also passed. [Native run output](../../../docs/interop/windows-ntfs-create.txt)

For the native replay, build the Go test package described above with `GOOS=windows GOARCH=amd64 GOTOOLCHAIN=go1.26.0 go test -c -o oracle.exe ./smb/server` and publish `tests/Smb.Server.Tests` for `win-x64`. Run `oracle.exe '-test.v' '-test.run=^TestPortCreateDispositions$'` from PowerShell in the guest for the Go server. For the managed replay, start `Smb.Server.Tests.exe --serve-go-fixture <temporary-NTFS-directory>`, set `SMB_FIXTURE_ROOT` to that directory and `SMB_FIXTURE_ENDPOINT` to the printed loopback address, then run the same oracle again. The client uses the fixture's SMB connection for each operation and checks the resulting file directly on NTFS.

With desired access set to `FILE_APPEND_DATA`, the Linux x64 replay returned `STATUS_OBJECT_NAME_NOT_FOUND` for an absent file opened with `FILE_OPEN_IF`. On a four-byte existing file, Go and the managed host both reported `FILE_OPENED`. Successive writes at offsets 4 and 5 returned byte counts 1 and 2. CLOSE reported EOF 7, and a new read handle and the backing file both returned `seed!é` (UTF-8). The comparison script runs this case as `TestPortAppendOpen`. [Append fixture](append_open_test.go)

## CREATE with FILE_DIRECTORY_FILE on Linux

The fixture checks all six dispositions with `FILE_DIRECTORY_FILE` set. The table shows the pinned Go results on Linux x64 ext4. Managed `9dd0cd6` matched all 18 cases. The current managed server reports `STATUS_SUCCESS` and `FILE_CREATED` for an exclusive CREATE on an absent path. It returns a usable handle to the newly created directory and preserves the collision status and contents for both kinds of existing target. [Fixture](create_dispositions_test.go)

| Disposition | Absent path | Existing directory | Existing regular file containing `seed` |
| --- | --- | --- | --- |
| OPEN, OPEN_IF | Success, opened | Success, opened | Success, opened, kept `seed` |
| CREATE | Name collision | Name collision | Name collision, kept `seed` |
| SUPERSEDE, OVERWRITE_IF | Access denied | Access denied | Success, overwritten, truncated to zero |
| OVERWRITE | Access denied | Access denied | Success, opened, truncated to zero |

The fixture checks the CREATE action, attributes, allocation size and EOF against the resulting entry. Successful directory handles enumerate the child or return `STATUS_NO_MORE_FILES` for a new empty directory. Successful regular-file handles read `seed` or report EOF after truncation. WRITE returns `STATUS_ACCESS_DENIED` on each regular-file handle. A separate Linux managed VFS check uses two `LocalBackend` instances against the same directory and requires one successful exclusive open and one collision. [Managed VFS test](../../Smb.Server.Vfs.Tests/Program.cs)

Samba `smbclient` 4.22.10 authenticated with signing required over loopback SMB 3.0.2. The first `mkdir listing` succeeded and created the backing directory. Repeating it returned `NT_STATUS_OBJECT_NAME_COLLISION`. After seeding `listing/marker.txt` on disk, `cd listing; ls` returned that file and its correct size. The separately documented Linux wire-path behavior still applies to `put` with backslashes in its path. [Pinned Linux path observations](../../../docs/upstream-baseline.md#samba-fixture-and-observations)

## Rename and delete-on-close sharing

Copy `rename_delete_sharing_test.go` and `directory_pages_test.go` into `smb/server` in the pinned checkout. Run `GOTOOLCHAIN=go1.26.0 go test -count=1 -v -run '^TestPortRenameDeleteSharing$' ./smb/server` against Go. The repository's `compare-pinned-go.sh` replays the fixture against the managed server on Linux. For native Windows, use the same cross-compile and loopback procedure as the CREATE fixture with `'-test.run=^TestPortRenameDeleteSharing$'`. [Fixture](rename_delete_sharing_test.go)

On private NTFS overlays for Windows Server 2022 (20348.587) and 2025 (26100.32230), pinned Go and the managed candidate passed all four cases. With two opens on a file or directory, rename returned `STATUS_ACCESS_DENIED`. Closing the second handle still left rename blocked by the requesting handle. After both closes, the source reopened successfully and the destination was absent. A delete-pending CLOSE returned `STATUS_ACCESS_DENIED` with a second file handle open, whether deletion was requested at CREATE or with `FileDispositionInformation`. A second CLOSE of the same handle returned `STATUS_INVALID_HANDLE`. The surviving handle and a fresh open both read the original data. After all handles closed the file remained, and a fresh delete-on-close with a sole handle removed it. The managed baseline at `6b12ea0` returned `STATUS_SUCCESS` for the two initial renames and the two delete-pending closes on both guests. Go 1.26.0's Windows open shares reads and writes. The managed local handles now use that sharing mode. [Go Windows open](https://github.com/golang/go/blob/go1.26.0/src/syscall/syscall_windows.go#L377-L396) · [Windows sharing modes](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)

Both Windows guests also passed all 22 managed VFS checks and 14 managed server checks. On Linux, both servers allowed rename and unlink with the second handle open, and surviving file handles stayed readable. All four Linux fixture cases passed against both servers, along with the managed VFS, server, host and offline client suites.

## Exact-name and case-only rename on NTFS

The fixture opens an ordinary file or directory named `item` with delete access and all three SMB share flags. It sends one `FILE_RENAME_INFORMATION` request per open. The following SET_INFO replies were identical on native Windows Server 2022 (20348.587) and Server 2025 (26100.32230), for both files and directories. Each run used a private NTFS directory on a disposable guest overlay. [Fixture](rename_case_windows_test.go)

| Target | ReplaceIfExists | Pinned Go `d07dc723` | Managed `07849dd` | Managed with fix |
| --- | --- | --- | --- | --- |
| `item` | false | `0xC0000035` | `0xC0000035` | `0xC0000035` |
| `item` | true | `0xC0000022` | `0x00000000` | `0xC0000022` |
| `ITEM` | false | `0xC0000035` | `0xC0000035` | `0xC0000035` |
| `ITEM` | true | `0xC0000022` | `0xC0000022` | `0xC0000022` |

Without replacement, the existing destination returns `STATUS_OBJECT_NAME_COLLISION`. With replacement, the requesting handle's native sharing mode denies the rename (`STATUS_ACCESS_DENIED`). The managed exact-name shortcut previously returned `STATUS_SUCCESS`. After SET_INFO, READ returned the seed bytes or QUERY_INFO reported a directory on the original file ID. CLOSE succeeded and parent enumeration found the original spelling in all eight cases.

A direct VFS control closed the handle before calling its path-based Rename. On both servers and both guests, either target spelling collided without replacement. With replacement, both calls succeeded and NTFS enumeration showed the requested spelling. A managed control on a 293-character path received a sharing violation while another opener remained, then succeeded and retained the file contents after that opener closed. The existing Linux `TestPortRenameOpenFile` also passed all four cases against both servers, including subsequent renames using the original path.

To reproduce, overlay `rename_case_windows_test.go` and `directory_pages_test.go` into the pinned Go checkout's `smb/server` package and build with `GOOS=windows GOARCH=amd64 GOTOOLCHAIN=go1.26.0 go test -c -o oracle.exe ./smb/server` (add `-overlay <overlay.json>` when using a Go overlay). In the Windows guest, run `.\oracle.exe '-test.v' '-test.run=^TestPortWindowsRenameCase$'` against Go. For the managed replay, start the published win-x64 `Smb.Server.Tests.exe --serve-go-fixture <private-NTFS-directory>`, set `SMB_FIXTURE_ROOT` to that directory and `SMB_FIXTURE_ENDPOINT` to the printed loopback endpoint, then repeat the same command.

## Tree replies and open-handle metadata

On a local disk share, explicit CLOSE removed a file marked delete-pending through SET_INFO. TREE_DISCONNECT and LOGOFF each left a separately marked file on disk with its original bytes. After TREE_DISCONNECT, a read on the retired tree returned `STATUS_NETWORK_NAME_DELETED`, while an already open handle on the second mount still read its file successfully. Both servers passed the same [disk teardown fixture](tree_replies_test.go).

The standalone tree replay checks nine responses. Both hosts report disk type for the configured disk share and the built-in `IPC$` share, with share flags `0x30`, capabilities zero and maximal access `0x001f01ff`. Share lookup is case-sensitive. Repeating a successful disconnect returns `STATUS_NETWORK_NAME_DELETED`. The replay compares the response bodies and IDs, and leaves signature verification to the signed-session fixtures. [Tree replies](tree_replies_test.go)

The named-pipe replay opens `srvsvc`, `\srvsvc` and `\PIPE\srvsvc` on the built-in IPC share. Go samples creation, write, access and change time in that order. The managed baseline sometimes returned an access time one or more FILETIME ticks earlier than its write time. The corrected CREATE, FILE_BASIC_INFORMATION query and CLOSE returned the same four times for the lifetime of each open. Equal timestamps are allowed at the clock's resolution. [Paired pipe fixture](tree_replies_test.go)

The SRVSVC replay checks complete WRITE, READ and PIPE_TRANSCEIVE response bodies on both servers with a disposable disk share. The pinned 56-byte bind acknowledgment arrived in reads of 13 and 43 bytes. The managed 68-byte acknowledgment includes the pipe endpoint and arrived in reads of 13 and 55 bytes. Two writes at different offsets arrived while the bind reply was pending. The second write supplied the 184-byte level-one enumeration of `IPC$` and `share`, which arrived in reads of 71 and 113 bytes on both servers. The managed reply puts the share records in the declared container and sets the IPC share type. Transceives returned their own RPC call IDs and preserved the queued request and unread response. The next read after both replies drained returned `STATUS_END_OF_FILE`. Both servers copied the request's 4,096-byte maximum output value into the IOCTL response flags. [Paired SRVSVC fixture](srvsvc_exchanges_test.go)

A registered pipe handler returned its callback count with each nonempty reply. Both servers invoked it once per transaction and returned its full five-byte response at `MaxOutputResponse` values 0, 4, 5, and 6. Each IOCTL response echoed the requested limit in its flags. An empty handler reply produced a 48-byte body with zero output offset and length. A request with no input still invoked the handler, and READ after every transaction returned `STATUS_END_OF_FILE`. [PIPE_TRANSCEIVE limit replay](backend_status_test.go)

The directory and open-handle fixtures check all 256 file and filesystem class values on both an ordinary file and a directory. Supported classes are also queried at each output-length boundary. On both servers the two fixtures compared 3,216 replies per server. Another 16 queries checked two simultaneous opens. Marking and then clearing delete-pending was visible through FILE_STANDARD_INFORMATION and FILE_ALL_INFORMATION only on the selected open. [Directory and class checks](directory_pages_test.go) · [Open-handle checks](query_info_handles_test.go)

## Named disk share registration order

The loopback replay uses two `WithShares` options on Go `d07dc723` and the equivalent ordered `SmbServerOptions.Shares` list on the managed server. Six disposable disk roots each contain a distinct marker. Both servers use the last registration for each exact spelling of `docs` and `Docs`. Reversing the batches changes both winning roots, while the default `IPC$` SRVSVC reply retains every registration in order, including both exact-name duplicates. The replay compares the complete enumeration body on both hosts. [Registration replay](share_registration_test.go)

| Batch order | `docs` marker | `Docs` marker | SRVSVC names in order |
| --- | --- | --- | --- |
| Forward | `5` | `4` | `IPC$`, `zeta`, `docs`, `Docs`, `alpha`, `Docs`, `docs` |
| Reversed | `1` | `2` | `IPC$`, `alpha`, `Docs`, `docs`, `zeta`, `docs`, `Docs` |

Run the focused replay with a checkout of the pinned Go revision. The existing registration captures also record the empty-list result from the two public client decoders on the pinned SRVSVC payload. [Earlier registration captures](../../Smb.Server.Vfs.Tests/Reference/README.md#srvsvc-share-capture)

```sh
bash tests/Smb.Server.Tests/compare-pinned-go.sh /path/to/pinned/go-smb-server --share-registration-only
```

### Share name getter order and exact IPC registration

The managed constructor at `87a5dc4` and Go `d07dc723` passed both loopback cases on Linux x64. Each case registered three shares backed by separate temporary directories with distinct marker files. The two outer getters returned `lookup-a` and `lookup-b` on their first reads, then `listed-a` and `listed-b` on later reads. Both servers mounted the first names and returned `STATUS_BAD_NETWORK_NAME` for the second names. Serving these requests left the getter count unchanged. [Managed fixture](../Program.cs) · [Go fixture](share_registration_test.go)

| Middle registration | Getter invocation order | Observed `IPC$` behavior |
| --- | --- | --- |
| `ipc$` | `lookup-a`, `ipc$`, `lookup-b`, then the same three again | `ipc$` mounted the caller's disk. Default `IPC$` returned an SRVSVC enumeration of `IPC$`, `listed-a`, `ipc$`, `listed-b` in that order. |
| `IPC$` | `lookup-a`, `IPC$`, `lookup-b` | `IPC$` mounted the caller's disk. Opening `srvsvc` returned `STATUS_OBJECT_NAME_NOT_FOUND`. Mounting `ipc$` returned `STATUS_BAD_NETWORK_NAME`. |

Run the managed fixture from the repository root. Copy the Go fixture into `smb/server` of a writable checkout at the pin and run the second command there.

```sh
dotnet run --project tests/Smb.Server.Tests -c Release -- --check-share-name-getters
go test ./smb/server -run '^TestPortShareNameGetters$' -count=1 -v
```

## Standalone NTLMv2 file and filesystem information

The signed SMB 3.0.2 replay checks complete QUERY_INFO and SET_INFO response bodies and verifies their signatures. Basic, all, and network-open information repeat the local modification time as creation, access, and write time and sample a fresh change time. Both servers report current file size, disposition and directory flags. The three supported filesystem queries return volume, size, and filesystem attribute bytes on file and directory handles. The seven unsupported disk file setters and both filesystem setters return `STATUS_NOT_SUPPORTED`. The original file contents stay intact. [Signed replay](../StandaloneInformation.cs) · [QUERY_INFO classes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d623b2f7-a5cd-4639-8cc9-71fa7d9f9ba9) · [SET_INFO classes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ee9614c4-be54-4a3c-98f1-769a7032a0e4)

Pinned Go sends 84 bytes of FileAllInformation and returns `STATUS_INVALID_PARAMETER` for file stream, alternate name, and normalized name queries. Managed sends the complete 100-byte FileAllInformation with an empty name and includes a zero placeholder when the client offers room for 101 bytes. Its stream query reports the default file stream and an empty directory stream list. Its alternate and normalized name queries return `STATUS_NOT_SUPPORTED`. The managed fixture also checks an output limit below the fixed information size and a stream output limit that cannot fit a complete record. [Managed userspace regression](../../../docs/interop/Linux/managed-file-operations.md)

On Linux, FILE_BASIC_INFORMATION SET_INFO with the hidden bit set changes the disk mode to `0400`. The read-only, archive, and normal bits on their own leave the disk mode alone. The file still reports archive over SMB after chmod. Setting access and write times alongside the hidden bit persists both times on disk. A standalone change-time update leaves both times untouched. End-of-file grows the file from seven to ten bytes with a zero-filled tail, and standard information reports the disposition bit as it is set and cleared.

After a standalone SMB rename moves an open file's parent directory, setting the hidden bit returns `STATUS_OBJECT_NAME_NOT_FOUND` while the old path is missing. When a regular file takes the parent's old path, pinned Go returns `STATUS_ACCESS_DENIED`. Managed revision `ae1726b` reported `STATUS_OBJECT_NAME_NOT_FOUND` because the Unix mode setter treated the regular-file ancestor as a missing path. The corrected managed server returns `STATUS_ACCESS_DENIED`. On both servers the original handle still reads the moved file, and its mode and modification time remain intact.

Run the managed test suite with `dotnet run --project tests/Smb.Server.Tests -c Release`. For a focused pinned replay, overlay [file_compounds_test.go](file_compounds_test.go) at `smb/server/file_compounds_test.go` in the pinned checkout. Set `SMB_COMPOUND_TEST_HOST` to the absolute path of the built `Smb.Server.Tests.dll`, then run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortStandaloneInformation$' ./smb/server`.

## File metadata IOCTLs

The signed NTLMv2 fixture opens independent SMB 3.0 and 3.0.2 sessions against a server configured for 3.0.2. Both implementations return a 72-byte `FSCTL_VALIDATE_NEGOTIATE_INFO` body with the server GUID, large-MTU capability, and advertised signing mode. The managed required-signing server advertises `0x0003` and returns the selected dialect, an input offset at the buffer, and zero response flags. The pinned Go server advertises `0x0001` and returns its configured maximum dialect and the legacy IOCTL fields in both sessions. The fixture verifies each signature, message ID, session ID, tree ID and complete IOCTL body. [Signed control fixture](../SignedFileSystemControls.cs)

`FSCTL_QUERY_NETWORK_INTERFACE_INFO` and a wait for the registered `srvsvc` pipe each returned a 48-byte response, echoing the all-ones FileId and the requested output limit in the response flags. The pipe opened after the wait. On the disk tree both servers rejected the resume-key request with `STATUS_NOT_SUPPORTED`. The fixture then checks dispatch of `COPYCHUNK` and `COPYCHUNK_WRITE` on an open target using an opaque fixture key. Both returned the same eight-byte error body, and a subsequent read returned the original target contents. [Paired Go runner](file_compounds_test.go) · [Pipe wait input format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/f030a3b9-539c-4c7b-a893-86b795b9b711)

The disk fixture requests compression state, object ID, snapshots, and a copy resume key on an open file. With the unused trailing byte sent by the pinned Go client, both servers return `STATUS_NOT_SUPPORTED`. A standalone request with an empty buffer returns `STATUS_INVALID_PARAMETER` on both. MS-SMB2 permits a zero-length IOCTL buffer. [Fixture](file_metadata_ioctl_test.go) · [SMB2 IOCTL request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5c03c9d6-15de-48a2-9835-8fb37f8a79d8)

When the 56-byte body precedes a related CLOSE, both implementations return `STATUS_NOT_SUPPORTED` with an eight-byte error body for all four controls. The skipped CLOSE echoes the status. It has an eight-byte error body in managed and occupies only the header in pinned Go. A subsequent READ on the original handle returns the seed bytes. [Comparison runner](../compare-pinned-go.sh)

## Signed pipe transceive replies

With signed standalone SMB 3.0.2 requests on Linux loopback, managed `87a5dc4` and pinned Go `d07dc723` each returned `STATUS_SUCCESS` and the entire reply in the IOCTL output buffer, including when `MaxOutputResponse` was smaller than the reply. The NTLMv2 peer signs the pipe requests and verifies the IOCTL and READ response signatures, IDs and output bytes. Go advertised optional signing and the managed fixture required signing. [Signed fixture](../SignedFileSystemControls.cs)

| Pipe operation | Requested output counts in bytes | Output count in bytes |
| --- | --- | ---: |
| Echo | 2, 5, 8 | 5 |
| Default `srvsvc` BIND on pinned Go | 16, 56, 64 | 56 |
| Default `srvsvc` BIND on current managed server | 16, 68, 76 | 68 |
| Default `srvsvc` share enumeration | 16, 236, 256 | 236 |

The echo reply contained `31 00 FE 41 A5`. The SRVSVC bind acknowledgment and level-one enumeration each contained the requested RPC call ID. Both servers copied the requested count into the IOCTL response flags. An ordinary READ on the same idle handle after every transceive returned `STATUS_END_OF_FILE`. With two echo bytes still unread and a separate two-byte WRITE queued, a transceive with a two-byte output limit returned all five of its own bytes. Subsequent reads returned the two bytes from the earlier reply, the two bytes from the queued write, and then `STATUS_END_OF_FILE`.

Run the managed suite with `dotnet run --project tests/Smb.Server.Tests -c Release`. For the focused Go replay, overlay [file_compounds_test.go](file_compounds_test.go) at `smb/server/file_compounds_test.go` in a checkout of Go `d07dc723`. From that checkout, set `SMB_COMPOUND_TEST_HOST` to the absolute path of the built `Smb.Server.Tests.dll` and run `GOTOOLCHAIN=go1.26.0 go test -count=1 -v -overlay <overlay.json> -run '^TestPortSignedFileSystemControls$' ./smb/server`. The signed pipe cases also run in the full paired server comparison. [Comparison runner](../compare-pinned-go.sh)

## Directory pages and compound query offsets

The signed SMB 3.0.2 fixture authenticates with NTLMv2, creates a directory, writes real files over SMB, and opens the directory twice. It verifies response signatures, sizes, record offsets and names. The managed server continues from the last entry returned and keeps the active pattern on unflagged continuation. A restart can reuse that pattern with an empty name, or replace it with a newly supplied pattern. `SMB2_REOPEN` starts a fresh search and leaves the other handle's position intact. A restart after creating `c.txt` finds the new file. Continuations also work with a 32-byte fixed request body when the pattern is omitted.

| Request | Pinned Go | Managed |
| --- | --- | --- |
| `SMB2_RETURN_SINGLE_ENTRY` with multiple matches | Returns a normal page | Returns one entry and leaves the rest available |
| 81-byte window when `alpha.txt` first needs 82 | `STATUS_NO_MORE_FILES` | `STATUS_BUFFER_TOO_SMALL`, with the first entry still pending |
| Retry with 82 bytes | Returns an 88-byte padded record and completes the scan | Returns the 82-byte record, then resumes at `b.txt` |
| QUERY_DIRECTORY following a 72-byte ECHO | Buffer offset 144 from the frame start | Buffer offset 72 from the directory reply header |

The [managed fixture](../DirectoryQueries.cs) runs in the server suite. To replay it against the pin, overlay [file_compounds_test.go](file_compounds_test.go) at `smb/server/file_compounds_test.go`, set `SMB_COMPOUND_TEST_HOST` to the absolute path of the Release `Smb.Server.Tests.dll`, and run `GOTOOLCHAIN=go1.26.0 go test -count=1 -v -overlay <overlay.json> -run '^TestPortDirectoryQueries$' ./smb/server` from the pinned checkout. The [comparison runner](../compare-pinned-go.sh) also includes the test.

Copy `directory_pages_test.go` into `smb/server` at the pinned revision. Run `GOTOOLCHAIN=go1.26.0 go test -count=1 -v -run '^TestPortDirectoryPages$' ./smb/server` to exercise Go. The repository's `compare-pinned-go.sh` sends the same queries to the managed server. Two handles open the same directory while a file is created and resized. A no-match scan can retry without a flag. Restarting one handle leaves the other handle’s scan state intact. Regular-file and filesystem queries each cover all 256 class values, both standalone and following ECHO. On the regular file, 936 replies cover basic, standard, all, and network-open information, every byte cutoff, and invalid-class status. The file has a fixed modification time. Each returned change-time prefix must be consistent with a fresh timestamp sampled during the query, with a millisecond of clock tolerance. The filesystem subtest checks 672 replies. For the three supported classes it checks every truncation boundary, the reported offsets and lengths, and the returned volume, size, and attribute bytes.

The pinned server requires a budget of 76 bytes for `é.txt` and returns an 80-byte record. The managed server budgets the 74 bytes of encoded content and omits trailing alignment padding if the padded record exceeds the limit. The same rule applies to a page with more than one record. Records followed by another entry retain their full alignment padding. Reopening with an empty pattern lists all three files as FileIdBoth records. Restarting with FileNamesInformation (0x0c) returns the matching name in the pinned server's FileDirectoryInformation layout. A separate 96 KiB request returns 160 long names in a single 80,640-byte directory buffer on both servers. [Directory record alignment](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/b38bf518-9057-4c88-9ddd-5e2d3976a64b)

On Linux, querying a directory through an open regular-file handle returns `STATUS_ACCESS_DENIED` on both servers. The local backend reports `ENOTDIR`, and the same handle closes successfully after the query. The managed baseline returned `STATUS_OBJECT_NAME_NOT_FOUND`.

The custom-backend directory fixture lists a ten-byte filename beginning with `e2 82 41` and ending in `水🌲`, followed by `文🌲`. The first name encodes as `fd ff fd ff 41 00 34 6c 32 f3` in this replay. Pinned Go needs budgets of 84 and 124 bytes for the first name in the two layouts. The managed server returns it at 74 and 114 bytes. The complete two-entry pages occupy 152 and 232 bytes, including zero padding. [Byte-valued directory fixture](backend_status_test.go)

The pinned server counts offsets from the beginning of the frame. QUERY_DIRECTORY and QUERY_INFO each report 72 alone and 144 following a 72-byte ECHO response, and READ reports 80 and 152 respectively. The managed server counts from each command header and reports 72 for either query and 80 for READ in both positions. The fixture checks the payload bytes as well as each declared offset.

All 12 Release test programs and the pinned server replay passed on Linux x64. The go-smb2 and packaged managed clients each received all 3,100 names and sizes from the fixed server across 20 successful queries per listing. [Public client replay](../../Smb.Client.Tests/README.md#large-directory-enumeration)

The missing-file compounds send related CLOSE, with or without a preceding related QUERY_INFO. Both servers return `STATUS_OBJECT_NAME_NOT_FOUND` for each command and echo the all-ones session and tree IDs for skipped requests. Each skipped reply occupies 64 bytes in pinned Go and 72 bytes in managed. The managed signing-required test verifies both signed ERROR responses with the established session key.

## Configured dialect and initial credit grant

On Linux x64, eight fresh loopback listeners per implementation compared the public constructors at Go `d07dc723` and managed `4ecfe9e`. Every client offered 3.1.1, 2.1, 3.0.2, 2.0.2, and 3.0 in that order, with signing enabled, a zero credit charge, and one requested credit. Each Go constructor applied `WithDialect(0x0300)` and `WithMaxCredits(24)` before applying the values shown below. Each managed constructor used the listed final settings.

| Dialect ceiling | Credit ceiling | Selected dialect or status on both servers | Granted |
| --- | ---: | --- | ---: |
| 0x0202 | 1 | 2.0.2 | 0 |
| 0x0210 | 24 | 2.1 | 23 |
| 0x0300 | 8,192 (default value) | 3.0 | 8,191 |
| 0x0302 | 65,535 | 3.0.2 | 65,534 |
| 0x0303 | 65,536 | 3.0.2 | 65,535 |
| 0x0311 | 65,537 | 3.1.1 | 65,535 |
| 0xffff | 4,294,967,295 | 3.1.1 | 65,535 |
| 0x0201 | 1 | STATUS_NOT_SUPPORTED | 0 |

The table records the original positive-ceiling comparison. The current managed implementation honors the requested credits up to the configured ceiling and grants at least one on NEGOTIATE. The managed matrix varies both the ceiling and the requested amount. The Go replay retains the table's original expectations.

Run `tests/Smb.Server.Tests/compare-pinned-go.sh /path/to/pinned/go-smb-server` for the Go cases and `dotnet run --project tests/Smb.Server.Tests -c Release` for the managed cases. [Go fixture](negotiation_limits_test.go) · [Managed fixture](../Program.cs) · [Pinned Go constructor and credit accounting](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/server.go)

## Compound credit grants

With the default credit ceiling, Go `d07dc723` replenishes the charge separately for every command, including a skipped CLOSE. The managed server can grow the balance when the client requests additional credits. The SMB 3.0.2 guest fixture compares all eight response headers across three compounds and a subsequent ECHO. [Fixture](compound_credits_test.go)

| Commands | Requested and managed grant | Credit charge and Go grant | NextCommand offsets |
| --- | --- | --- | --- |
| ECHO, ECHO | 8, 17 | 1, 1 | 72, 0 |
| CREATE, WRITE, CLOSE | 7, 1, 5 | 1, 3, 1 | 160, 80, 0 |
| Missing-file CREATE, skipped CLOSE | 9, 4 | 1, 1 | 72, 0 |
| Subsequent ECHO | 12 | 1 | 0 |

The 131,073-byte WRITE advanced the next message ID by three. CLOSE reported the written length and the backing file matched the input. Both parts of the missing-file compound returned `STATUS_OBJECT_NAME_NOT_FOUND`. Go set the signed flag on guest replies for recognized sessions. The managed guest replies were unsigned because its authenticator supplied no session key. The skipped CLOSE echoed all-ones session and tree IDs and was unsigned on both servers. [Comparison runner](../compare-pinned-go.sh)

## Successful related file compounds

Run the managed fixture with `dotnet run --project tests/Smb.Server.Tests -c Release`. To replay against Go, copy `file_compounds_test.go` into `smb/server` in a writable checkout of the pinned revision `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. From that checkout, run:

```sh
SMB_COMPOUND_TEST_HOST=/absolute/path/to/tests/Smb.Server.Tests/bin/Release/net10.0/Smb.Server.Tests.dll \
  GOTOOLCHAIN=go1.26.0 go test -count=1 -timeout=30s -run '^TestPortSuccessfulFileCompounds$' -v ./smb/server
```

The same NTLMv2 SMB 3.0.2 peer runs both workflows on disposable loopback shares. The common successful replay sends unsigned compound requests after authentication with concrete session and tree IDs. WRITE, READ, and CLOSE inherit the CREATE FileId from an all-ones placeholder. QUERY_INFO carries the concrete FileId for Go compatibility.

| Workflow | Response starts | `NextCommand` values | Zero padding | Pinned Go offset | Managed offset | Count |
| --- | --- | --- | --- | --- | --- | --- |
| CREATE / WRITE / QUERY_INFO / CLOSE | 0, 160, 240, 336 | 160, 80, 96, 0 | 7, 0, 0, 0 | 312 | 72 | 24 bytes |
| CREATE / READ / CLOSE | 0, 160, 248 | 160, 88, 0 | 7, 3, 0 | 240 | 80 | 5 bytes |

Every response in the successful replay returns `STATUS_SUCCESS` and carries its request's command and message ID and the mounted session and tree IDs. WRITE writes five binary bytes at file offset two. QUERY_INFO and CLOSE report a seven-byte file, and disk verification includes the two zero bytes preceding the write. READ requests 16 bytes at offset two and returns the five bytes. The final CLOSE deletes the file, and each closed FileId returns `STATUS_INVALID_HANDLE` when reused.

Both servers accept a 40-byte QUERY_INFO and a 48-byte READ body before CLOSE. Go passes the remaining frame to the parsers, where the next command satisfies the extra-byte minimum for an unused buffer. Managed accepts the 40-byte empty-input QUERY_INFO standalone or in any compound position. Pinned Go returns `STATUS_INVALID_PARAMETER` for that QUERY_INFO when sent alone or last. Both servers reject the 48-byte READ body sent alone. [QUERY_INFO request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d623b2f7-a5cd-4639-8cc9-71fa7d9f9ba9) · [READ request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/320f04f3-1b28-45cd-aaa1-9e5aed810dca)

With signing required, C# completes both workflows using all-ones session, tree, and FileId placeholders and verifies every reply signature over the transmitted command including its padding. Go returns `STATUS_ACCESS_DENIED` at the first CREATE of both signed replays because it verifies the first signature over the remaining frame. The common replay also shows that Go's final CLOSE signature verifies as transmitted. Its preceding signatures verify against the response bytes before Go updated `NextCommand` and added padding. Two unsigned controls isolate Go's inheritance differences. An all-ones QUERY_INFO FileId produces `STATUS_INVALID_HANDLE` after a successful WRITE, and all-ones header IDs produce `STATUS_USER_SESSION_DELETED` at READ. [Pinned compound handler](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/server.go#L301-L438)
