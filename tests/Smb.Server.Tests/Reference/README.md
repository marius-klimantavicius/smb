# Server backend error reference fixture

The [pinned Go test inventory](upstream-tests.md) maps all 40 upstream server-repository tests and 11 benchmarks to the managed assertions, fixtures, and remaining gaps.

Copy `backend_error_test.go` into `smb/server` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and run the following from that checkout.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortBackend(ErrorContinues|MetadataAndRead)$' -v ./smb/server
```

The client observes `STATUS_ACCESS_DENIED` for an application-specific open failure, then successfully opens another file on the same connection. The managed server test also checks a backend read timeout, lazy enumeration failure, and custom pipe exception followed by successful operations. The C# pipe callback can throw an exception, while the Go interface returns only the result bytes.

The metadata and READ fixture wraps a disposable disk file. Both servers send the wrapper's four edited timestamps in CREATE, QUERY_INFO, and CLOSE. A read for eight bytes starting at offset one returns `bc` with a two-byte count. A read at the end of the file and a zero-length read both return `STATUS_END_OF_FILE`. The managed fixture verifies that the server invokes `ReadWithResult` for each request. At managed revision `151cda4`, the inherited exact timestamps took precedence over the wrapper's edits and the server called its count-only method. Run the managed fixture with `dotnet run --project tests/Smb.Server.Tests -c Release`. [Managed fixture](../BackendContract.cs)

## Listener and logging

Copy `listener_logging_test.go` into `smb/server` in the pinned checkout and run:

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPort(DefaultListener|Listener)Logging$' -v ./smb/server
```

The default Go fixture starts and stops the public server in a subprocess on `127.0.0.1:0`. After one clean TCP disconnect, stderr contains exactly one timestamped INFO record with the bound address. The structured fixture checks a TCP service name and verifies the message, level, and fields for the startup record, clean disconnect, and existing frame diagnostics. It uses a custom process default at Info and `WithLogger` at Debug.

From this repository, run `dotnet run --project tests/Smb.Server.Tests -c Release` and `dotnet run --project tests/Smb.Host.Tests -c Release`. The managed server checks the default stderr line across a normal start and stop, listener rebinding, `TraceSource` filtering, callback-only output, and both explicit options together. The host test checks that each of the eight modes writes exactly one startup line to stderr on an ephemeral loopback port.

On the tested Linux host, the default Go resolver and the managed resolver both recognized `HTTP`, its local alias `WWW`, and `Microsoft-DS`. Both accepted leading ASCII whitespace before `0` and rejected a trailing space. Go with `GODEBUG=netdns=go` rejected leading whitespace. The system Go resolver accepted the legacy wildcard spelling `0:0` and wrapped the out-of-range port in `127.0.0.1: 65536`. The managed listener rejects both spellings.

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

The `PORT_TIMESTAMP` rows contain the case name, input FILETIME, callback Unix seconds and nanoseconds, disk Unix seconds and nanoseconds, and the FILETIME sent back by QUERY_INFO. The Linux fixture was recorded on ext4, which clamped January 1900 to Unix second −2147483648. The Windows fixture produced identical results on Server 2022 and Server 2025. The VFS tests verify the Linux nanosecond values on a filesystem with matching precision. The SMB tests compare the wire values at the local test filesystem's precision and range.

## Directory change notifications

Copy `change_notify_test.go` into `smb/server` in the pinned Go checkout and run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortNotifyDirectoryChanges$' -v ./smb/server`. It starts a local reference server and uses a temporary directory for each case. The repository's `compare-pinned-go.sh` runs the same seven cases against the managed server. The fixture checks asynchronous status, IDs, credits, filter behavior, and the exact final body for output buffers above, at, and below one record's size. It also logs delivery time from subscription.

Copy `change_notify_batches_test.go` into the same package to check mixed batches and first-record frequencies.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortChangeNotify(Batches|FirstRecordBias)$' -v ./smb/server
```

The bias fixture measures 100,000 fresh snapshots at both nine and fifteen entries with room for one record. On linux/amd64, the first inserted name appeared first in about 31% and 16% of trials, respectively. The managed loopback suite compares the distributions within a sampling tolerance and checks membership after table splits. Individual orders vary with the map hash and iterator offsets. The managed layout draws independent random hashes for each snapshot to reproduce the selection distribution across platforms.

## Regular-file CREATE dispositions

The disk fixture opens an existing file and an absent file with each of the six dispositions. It checks the CREATE status, action, allocation size and end of file, then appends a byte on the returned handle, closes it and compares the file contents. On both platforms the pinned disk backend returns `STATUS_OBJECT_NAME_NOT_FOUND` for `FILE_OPEN_IF` on a missing file. For `FILE_OVERWRITE`, it creates or truncates the file and reports `FILE_OPENED`. [Fixture](create_dispositions_test.go)

All 12 cases passed against the Go and managed servers on Linux x64 and against both Windows x64 server binaries under Wine. The Windows binaries permitted WRITE on handles returned by `FILE_CREATE` and `FILE_SUPERSEDE`. The Linux binaries returned `STATUS_ACCESS_DENIED` for WRITE on those handles. A separate Linux test ran with umask `0400`. The initial handle remained readable for both dispositions, even though the new file lacked the owner-read mode bit.

To replay against Go, place `create_dispositions_test.go` and `directory_pages_test.go` in the pinned checkout's `smb/server` package, then run `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortCreateDispositions$' -v ./smb/server`. The repository's `compare-pinned-go.sh` repeats the same requests against the managed host.

## Directory pages and compound query offsets

Copy `directory_pages_test.go` into `smb/server` at the pinned revision. Run `GOTOOLCHAIN=go1.26.0 go test -count=1 -v -run '^TestPortDirectoryPages$' ./smb/server` to exercise Go. The repository's `compare-pinned-go.sh` sends the same queries to the managed server. Two handles open the same directory while a file is created and resized. A no-match scan can retry without a flag. After a successful page the handle reports `STATUS_NO_MORE_FILES` until a restart or reopen, which returns current metadata. Restarting one handle leaves the other handle’s scan state intact. Regular-file and filesystem queries each cover all 256 class values, both standalone and following ECHO. On the regular file, 936 replies cover basic, standard, all, and network-open information, every byte cutoff, and invalid-class status. The file has a fixed modification time. Each returned change-time prefix must be consistent with a fresh timestamp sampled during the query, with a millisecond of clock tolerance. The filesystem subtest checks 672 replies. For the three supported classes it checks every truncation boundary, the reported offsets and lengths, and the returned volume, size, and attribute bytes.

The fixture starts with three files. A search for `missing*.txt` returns `STATUS_NO_MORE_FILES`. A subsequent search for `b.txt` on the same handle returns the file without a restart flag. It checks the record chain, names, lengths, and end-of-enumeration status across retry, restart, and reopen. A 73-byte budget yields no entries. A retry with 74 bytes returns one padded 80-byte record. The multibyte name `é.txt` requires a budget of 76 bytes for the same 80-byte record. Successful enumeration marks the handle finished, even if only the first entry fit. A separate 96 KiB request returns 160 long names in a single 80,640-byte directory buffer on both servers. The fixture checks the complete ordered record chain and the length and offset in its response header.

The pinned server counts the output buffer offset from the start of the whole SMB response for both QUERY_DIRECTORY and QUERY_INFO. Each command reports 72 alone and 144 following a 72-byte ECHO response. Clients interpreting the latter field relative to the second SMB header see an offset 72 bytes past the payload start. The port preserves this upstream behavior.

The missing-file compound opens a nonexistent child and requests a related CLOSE. Both servers return `STATUS_OBJECT_NAME_NOT_FOUND` for each command. The skipped CLOSE starts at offset 72, occupies exactly 64 bytes, and echoes the all-ones session and tree IDs supplied by the caller. The managed signing-required test verifies the signatures of both response segments with the established session key.

The same fixture reads `abc` from a local file. Both hosts report data offset 80 for standalone READ. Following a 72-byte ECHO, both report 152 from the frame start. The same assertion runs against both hosts.
