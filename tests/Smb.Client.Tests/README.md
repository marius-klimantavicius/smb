# SMB client fixtures

The internal package accounting includes a NuGet-only consumer that runs the pinned standalone Go example workflow against both SMB hosts. [Package mapping and reproduction](../../docs/go-smb2-internal-accounting.md)

Run the offline checks with the .NET 10 SDK.

```sh
dotnet test tests/Smb.Client.Tests
```

The loopback checks exercise cancellation with one credit, including requests that receive an interim credit grant. They verify remote handle cleanup after cancellation, QUERY_DIRECTORY paging as grants change, and QUERY_INFO and IOCTL output windows with small grants. The clean EOF case distinguishes an SMB end-of-file response from closure of the transport.

## Error messages

Run `python3 tests/Smb.Client.Tests/Reference/run-error-messages.py` to compare zero-value errors and subsequent edits against go-smb2 v1.1.0. The separately compiled consumer restores only `Smb.Client` and its dependencies from a fresh local NuGet feed. The comparison checks the exact messages for status zero, `STATUS_ACCESS_DENIED`, and the unknown code `0xDEADBEEF`, reusing the codes from the existing status checks. [Go probe](Reference/probe-go-error-messages.go) · [NuGet consumer](Reference/ErrorMessages.cs.txt)

## Path helpers

The public byte separator predicate matches go-smb2 v1.1.0 on all 256 inputs. A separate NuGet consumer also inferred the delegate type for the existing character predicate. The path comparison covered all three-part combinations of 17 components with normalization enabled and disabled (9,826 rows). The components included the empty string, dots, both slash styles, a drive prefix, a range, wildcards, Unicode, a newline and a null character. Go and C# agreed on base, directory, normalized path and pattern, split components, simplified pattern, validation, and the result or error of matching against `name`. [Managed path checks](ClientTests.cs) · [Matcher boundary checks](HelperTests.cs)

Four short text matches on Linux x64 with optimized .NET 10 Release code allocated zero bytes per call, down from 64–168 bytes at `afec665`. Across five paired runs on one CPU, the normalized pattern `./dir/?.csv` went from 60 to 47 ns per call. The Greek character-class case went from 68 to 72 ns. A 641-character pattern continued to allocate 1,344 bytes per call. The matcher uses a bounded stack buffer for each input of up to 128 UTF-16 code units. [Matcher](../../src/Smb.Client/SmbPath.Match.cs)

### Standalone match results

Run `python3 tests/Smb.Client.Tests/Reference/run-match-reference.py` from the repository root. The runner verifies the go-smb2 v1.1.0 module archive and compares each `Match` result with a separately built consumer restored from a fresh local NuGet feed. On Linux x64 with Go 1.22.2 and .NET SDK 10.0.114, all 72 results agreed across 21 text and 15 byte cases in both normalization modes. All 17 syntax errors had the message `syntax error in pattern` and were identical to Go's `ErrBadPattern` or .NET's `SmbErrors.BadPattern` by reference. The consumer also verifies that `Match` and `MatchBytes` throw distinct `SmbBadPatternException` instances for those cases. [Inputs](Reference/match-cases.tsv) · [Go probe](Reference/probe-go-match.go) · [NuGet consumer](Reference/MatchResults.cs.txt)

| Pattern and name | Go `(matched, err)` with normalization enabled | With normalization disabled |
| --- | --- | --- |
| `*report.txt` against `year-end-report.txt` | `(true, nil)` | `(true, nil)` |
| `./.\dir/*.txt` against `dir\notes.txt` | `(true, nil)` | `(false, nil)` |
| `x[` against `y` | `(false, ErrBadPattern)` | `(false, ErrBadPattern)` |
| `x*[` against `y` | `(false, nil)` | `(false, nil)` |
| `./x*[` against `x` | `(false, ErrBadPattern)` | `(false, nil)` |
| `2A A9` against `C3 A9` (hex bytes) | `(true, nil)` | `(true, nil)` |
| `5B FF 5D` against `61` (hex bytes) | `(false, ErrBadPattern)` | `(false, ErrBadPattern)` |

## Dial transport ownership

The managed loopback fixture ran seven outcomes with each of the connected `Socket`, default-owned `Stream`, and `Stream` with `leaveOpen: true` overloads. It also checked a successful NTLM dial and LOGOFF on a caller-owned stream, then read the peer's raw bytes. The `ConnectAsync` test verified that an unsupported dialect left the listener without a connection. At `dbba70b`, the failed NEGOTIATE consumed the first four bytes of `queued bytes` on a caller-owned stream, and the unsupported dialect disposed a default-owned stream. [Managed fixture](DialTransportOwnershipTests.cs)

| Outcome | .NET default ownership | .NET `leaveOpen: true` | Pinned Go `DialContext` |
| --- | --- | --- | --- |
| Pre-canceled, canceled awaiting NEGOTIATE, canceled awaiting initial SESSION_SETUP | Socket and stream disposed before return. Peer saw EOF. | Caller read all bytes sent after the dial returned and could write back to the peer. | Connection stayed open. The SMB receiver consumed all three bytes written after the dial returned in each case. |
| NEGOTIATE `STATUS_NOT_SUPPORTED`, initial SESSION_SETUP `STATUS_LOGON_FAILURE` | Socket and stream disposed before return. Peer saw EOF. | Caller read all bytes coalesced with the error reply and all bytes sent after return, then wrote back to the peer. | Connection stayed open. The SMB receiver consumed all three bytes written after return for each rejection. |
| Missing initiator | Caller retained both transports and read all queued bytes. | Caller read all queued bytes and could continue direct I/O. | Returned `InternalError` with `Initiator is empty` before starting SMB I/O. The caller read all three post-return bytes. |
| Unsupported configured dialect | Caller retained both transports and read all queued bytes. | Caller read all queued bytes and could continue direct I/O. | Returned `InternalError` with `unsupported dialect specified` after launching the SMB workers. The SMB receiver consumed all three post-return bytes. |

The cancellation cases retained the original managed token and the `SmbContextException.Canceled` cause with `IsTimeout` false. Go reported `ContextError` wrapping `context.Canceled` with `Timeout()` false. In both clients the rejection outcomes reported the NEGOTIATE status through `SmbResponseException` or `ResponseError` and categorized initial SESSION_SETUP failure as an unexpected status through `SmbInvalidResponseException` or `InvalidResponseError`.

Go's failed dial returns the error directly and leaves closing to the caller. The transport consumes exactly the bytes of each frame. Once started, the connection receiver loops over frames until a read error. Context cancellation ends the request wait while the receiver continues reading. Successful Go LOGOFF closes the connection. The managed dial validates its captured settings before attaching or opening a transport. It keeps the documented default ownership, and a caller-owned stream can be used directly after failed dial cleanup or after a successful session ends. [Pinned Go dial](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L42-L73) · [Go worker startup](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L90-L108) · [Go request wait and receiver](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L474-L591) · [Go LOGOFF](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/session.go#L270-L284)

On Linux x64 with .NET runtime 10.0.14, all 23 managed cases passed, as did all 12 offline Release test programs. Copy `Reference/generate-read-file.go` and `Reference/dial-transport-ownership_test.go` into `cmd/dial-ownership` in a writable copy of the pinned go-smb2 v1.1.0 module. All seven Go cases passed with Go 1.26.0 in the verbose run and across 20 race-detector repetitions. A `net.Pipe` write in the reference fixture completes only when its bytes have been consumed, which lets the fixture identify the active reader after return. [Go fixture](Reference/dial-transport-ownership_test.go) · [Module source integrity](../../docs/upstream-baseline.md#source-integrity)

```sh
dotnet run --project tests/Smb.Client.Tests -c Release

# From the copied Go module
GOTOOLCHAIN=go1.26.0 go test -count=1 -v ./cmd/dial-ownership
GOTOOLCHAIN=go1.26.0 go test -race -count=20 ./cmd/dial-ownership
```

## Dialer reconfiguration

Both clients reused one dialer across four independently authenticated connections. The first configuration offered SMB 2.1, required signing, and used the default credit balance of 128. The second offered SMB 2.0.2, enabled signing, used a credit balance of seven, and authenticated a different account. The supplied GUID's 16 bytes were identical on two connections. The two dials with an empty GUID setting sent distinct generated GUIDs and left that setting empty. The scripted peers verified signed LOGOFF requests and returned signed replies. [Go fixture](Reference/dialer-reconfiguration_test.go) · [Managed consumer](../Smb.Client.Consumer.Tests/ClientConsumerTests.cs)

The managed consumer edits the settings while a NEGOTIATE reply is outstanding, verifies the active dial uses its original settings, and checks rejection of a corrupted SESSION_SETUP signature.

### Handshake credit requests

Both clients start with one available credit and send NEGOTIATE and both SESSION_SETUP requests without borrowing from that balance. Each reply adds its grant up to the configured balance limit. The first SESSION_SETUP requests the difference between the maximum and the current balance, with a one-credit fallback when the balance is full. Each NEGOTIATE and the final SESSION_SETUP start with a one-credit request. Requests also carry forward any shortfall from the preceding reply. [Pinned credit account](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/credit.go#L14-L26) · [NEGOTIATE and sequence reset](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L104-L148) · [SESSION_SETUP](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/session.go#L22-L122) · [Request defaults and shortfall](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L412-L428)

Both clients sent a wire charge of one on each handshake request. The first NEGOTIATE always requested one credit. The retry requested two when the wildcard reply granted zero. The first request after login was LOGOFF or TREE_CONNECT.

| Maximum balance | NEGOTIATE grants | SESSION_SETUP reply grants | First SESSION_SETUP | Final SESSION_SETUP | First request after login |
| ---: | --- | --- | ---: | ---: | ---: |
| 128 (default) | 1 | 1, 1 | 126 | 126 | 126 |
| 7 | 1 | 1, 1 | 5 | 5 | 5 |
| 128 (default) | 4 | 3, 2 | 123 | 121 | 120 |
| 7 | 4 | 2, 1 | 2 | 1 | 1 |
| 7 | 9 | 2, 1 | 1 | 1 | 1 |
| 7 | 1, 2 (wildcard retry) | 2, 1 | 3 | 2 | 2 |
| 7 | 1, 1, 1 (two wildcard retries) | 2, 1 | 3 | 2 | 2 |
| 7 | 2, 0 (wildcard retry) | 2, 1 | 5 | 4 | 4 |
| 1 | 1 | 1, 1 | 1 | 1 | 1 |
| 1 | 1 | 0, 1 | 1 | 2 | 2 |
| 1 | 0 | 0, 0 | 2 | 3 | 4 |
| 7 | 9 | 2, 0 | 1 | 1 | 2 |
| 7 | 0, 6 (wildcard retry) | 0, 0 | 1 | 2 | 3 |

Both clients completed the dial after a zero-credit challenge. At `b6fd388`, the managed client waited for a credit before sending the final request. A separate run canceled the updated dial while the final reply was outstanding and checked the original cancellation source. The managed peer also saw the transport close. Successful runs sent a signed final SESSION_SETUP reply. The managed consumer rejected a corrupted signature. Go enables its receiver's signature checks after SESSION_SETUP succeeds. [Pinned session activation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/session.go#L226-L250)

After one wildcard, both clients use message IDs `0, 1, 1, 2, 3` through LOGOFF. After two wildcards, both use `0, 1, 2, 1, 2, 3`. The subsequent connection offers SMB 2.1 directly. The managed fixture also changes the configured dialect during a retry and checks that the caller’s later selection takes effect on the dialer.

In the last three cases, both clients completed signed positional WRITE and READ through the public APIs. The first chunk used the configured balance of one or seven credits and transferred 65,536 or 458,752 bytes, respectively. A second one-credit request transferred the final three bytes. The fixtures checked credit requests and charges, offsets, file handles, data, and message ID progression. Both clients reset the message ID to one after the final NEGOTIATE.

The wire checks passed on Linux with Go 1.22.2 and .NET SDK 10.0.114. The managed consumer also passed when rebuilt outside the repository using only a fresh local NuGet feed. On Samba 4.22.10, the pinned Go example completed file I/O and cleanup at all five dialects. At `23b57be`, the managed Samba profile used bounded output sizing and passed all five dialects at `SMB_CLIENT_MAX_CREDITS=128` and `SMB_CLIENT_MAX_CREDITS=1`. [Historical matrix](Reference/dialect-matrix.md#integrated-client-credit-verification)

Run the separately compiled public API consumer from this repository's root.

```sh
dotnet run --project tests/Smb.Client.Consumer.Tests -c Release
```

Run the reference fixture from a disposable go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c` with `port_root` set to this repository's absolute path.

```sh
mkdir -p cmd/dialer-reconfiguration
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-close_test.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/dialer-reconfiguration_test.go" cmd/dialer-reconfiguration/
GOTOOLCHAIN=go1.22.2 GOWORK=off go test -mod=readonly ./cmd/dialer-reconfiguration \
  -run '^TestDialer(Reconfiguration|CreditRequests|LifecycleCreditRequests|FileCreditRequests)$' -v -count=1 -timeout=20s
```

### Credits for tree and session operations

TREE_CONNECT, TREE_DISCONNECT, LOGOFF, and file CLOSE send a credit charge of one and advance the message ID by one without borrowing from the available balance. Their replies still add credits up to the configured maximum and carry any request shortfall into the next credit request. CREATE, READ, WRITE, and other file operations that borrow a credit can wait for a grant. A multi-credit operation uses the available loan to size its request, and the managed client caps I/O at the negotiated limits and 1 MiB. [Pinned tree operations](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/tree_conn.go#L21-L77) · [Pinned LOGOFF](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/session.go#L270-L284) · [Pinned CLOSE](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1050-L1077) · [Loan and grant accounting](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/credit.go#L28-L76)

The signed SMB 2.1 fixture caps the balance at one. The first TREE_CONNECT grants zero, so CREATE must use the existing credit. CREATE then grants zero and exhausts the balance. A subsequent CREATE waits and can be canceled without sending a frame or taking a message ID. CLOSE, TREE_DISCONNECT, and the next TREE_CONNECT all proceed with the empty balance. The second TREE_CONNECT grants one credit, which allows another CREATE. The balance is empty again for the second CLOSE, TREE_DISCONNECT, and LOGOFF. Both clients send message IDs 3 through 11, each with a charge of one. Their credit requests are `1, 2, 3, 4, 5, 5, 6, 7, 8`. On the managed `d48e5bd` base, the first CREATE stalled waiting for a grant. [Managed consumer](../Smb.Client.Consumer.Tests/ClientConsumerTests.cs) · [Go fixture](Reference/dialer-reconfiguration_test.go)

### Credits for pending replies and file errors

Two signed SMB 2.1 traces use a maximum local balance of two and advertise large MTU support. Both begin with TREE_CONNECT requesting one credit and receiving zero, followed by CREATE requesting two and receiving two. The peers check signatures, message IDs, credit requests, charges, file handles and I/O lengths through the public APIs. [Go fixture](Reference/dialer-reconfiguration_test.go) · [Managed consumer](../Smb.Client.Consumer.Tests/ClientConsumerTests.cs)

| Trace | Operation | Message ID | Charge | Request | Reply grants |
| --- | --- | ---: | ---: | ---: | --- |
| Pending | First READ, with `STATUS_PENDING` and a successful final reply | 5 | 2 | 2 | 1 interim, 1 final |
| Pending | Second READ, sent while the first is pending | 7 | 1 | 2 | 0 |
| Pending | Third READ, sent after the first completes and completed before the second | 8 | 1 | 2 | 5 |
| File errors | CREATE returns `STATUS_OBJECT_NAME_NOT_FOUND` | 5 | 1 | 1 | 0 |
| File errors | READ returns `STATUS_END_OF_FILE` | 6 | 2 | 3 | 0 |
| File errors | WRITE returns `STATUS_ACCESS_DENIED` | 8 | 2 | 5 | 1 |
| File errors | READ succeeds with one byte | 10 | 2 | 6 | 0 |

Both grants to the pending READ are compared with its original request of two. Each grant makes one credit available and adds one credit to the next request. Both clients deliver the three READ results to their respective callers. The managed consumer at `a4c272a` requested one credit on the second READ. The managed receiver continues to use the interim grant when calculating how much of a canceled request's loan to return. The existing cancellation fixture checks that a late reply leaves the next request's buffer and credits alone. [Pinned receive accounting](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L732-L752) · [Managed receive accounting](../../src/Smb.Client/ClientConnection.cs) · [Cancellation fixture](ResponseBufferTests.cs)

The receiver applies the peer's grant and records any request shortfall. The file operation then refunds its loan before returning the error or handling EOF. The zero-grant CREATE and EOF cases leave two credits available for the next operation. The denied WRITE grants one and refunds its two-credit loan, and the next READ still uses at most two credits. That final short READ consumes both credits. A subsequent CREATE waits on the empty balance and can be canceled without sending a frame. The managed consumer at `a4c272a` sent the EOF READ with charge one and request two after the missing CREATE. [Pinned CREATE refunds](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L907-L977) · [Pinned READ refund](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1226-L1261) · [Pinned WRITE refund](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1655-L1690) · [Pinned balance cap](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/credit.go#L52-L76)

The complete managed client and consumer suites passed on .NET SDK 10.0.114. Both new pinned Go traces passed 30 runs with the Go 1.22.2 race detector. The packaged example completed file I/O and cleanup on both hosts with the established LOGOFF results. [Packaged example runner](Reference/run-client-example.py) · [Recorded LOGOFF results](../../docs/go-smb2-internal-accounting.md#standalone-example-on-authenticated-loopback)

## Session logoff

The Go and C# fixtures cancel a session view before sending, receive a permission error on the first LOGOFF, cancel the second LOGOFF in flight and then retry through the original session. An outstanding READ on the mounted share completes after the permission error. Following cancellation, the same open file reads the next byte at offset one while the late LOGOFF reply arrives. Both clients then close the file, accept the third LOGOFF reply and close the transport. A late denial for the canceled request leaves the retry unaffected. A transport that closes and then reports an I/O error still yields a successful protocol logoff. Explicit managed disposal reports the underlying close error. [Go fixture](Reference/session-logoff_test.go) · [Managed fixture](SessionLogoffTests.cs)

After success, the managed client reports a closed transport on another explicit LOGOFF. A pre-canceled view reports cancellation in both clients. The pin's result with a still-active context depends on teardown scheduling. Exploratory runs observed a transport error, deadline expiry and an upstream panic. The repeatable Go check ends with the pre-canceled view.

From a disposable go-smb2 checkout at `82da9ad`, set `port_root` to the managed checkout and run:

```sh
mkdir -p cmd/logoff
cp "$port_root/tests/Smb.Client.Tests/Reference/"{generate-read-file.go,file-close_test.go,session-logoff_test.go} cmd/logoff/
GOWORK=off go test -race ./cmd/logoff -count=30
```

## Interoperability

To run the signed keytab read, set `SMB_CLIENT_KEYTAB_UNC` to a non-empty fixture file, and set `KERBEROS_TEST_REALM`, `KERBEROS_TEST_KDC`, `KERBEROS_TEST_USERNAME`, and `KERBEROS_TEST_CLIENT_KEYTAB` for the client account. `SMB_CLIENT_PORT` defaults to 445.

```sh
dotnet test tests/Smb.Client.Tests --filter FullyQualifiedName=KerberosShareTests.ReadUncFileWithKeytab
```

The optional interoperability runner uses a disposable writable share and, when configured, a read-only share. It creates and removes files and directories. Supply credentials for a synthetic local account.

| Variable | Value |
| --- | --- |
| `SMB_CLIENT_HOST`, `SMB_CLIENT_PORT` | Direct TCP endpoint |
| `SMB_CLIENT_USER`, `SMB_CLIENT_PASSWORD`, `SMB_CLIENT_DOMAIN` | Fixture credentials. The domain may be omitted. |
| `SMB_CLIENT_SHARE`, `SMB_CLIENT_READONLY_SHARE` | Writable share and optional read-only share |
| `SMB_CLIENT_DIALECTS` | Comma-separated `Smb202,Smb210,Smb300,Smb302,Smb311` or `Default` |
| `SMB_CLIENT_MAX_CREDITS` | Client credit balance limit. Omit it for the default of 128. |
| `SMB_CLIENT_SIGNING` | Set to `1` to require signing |
| `SMB_CLIENT_ENCRYPTION` | Set to `1` to assert that the fixture requires encryption |
| `SMB_CLIENT_PROFILE` | Optional `samba`, `samba-signing`, `pinned-go`, or `pinned-csharp` |

```sh
dotnet run --project tests/Smb.Client.Tests -- interop
```

The Samba profile adds directory and filesystem metadata, Unicode, globbing, server-side copy, symbolic links, and read-only share checks. The signing profile accepts a signed FLUSH completion and checks for the reference signing error if Samba sends an unsigned interim reply. The pinned server profiles record the reference `FILE_ALL_INFORMATION` and LOGOFF behavior. For share enumeration, `pinned-go` expects an empty list and `pinned-csharp` expects `IPC$` and the configured fixture shares.

Samba 4.22.10 can create and read reparse data for symbolic links. The Samba profile checks the pinned Go client’s SMB 3.1.1 behavior for two root-level relative links. Samba sends aligned error context data for the odd-length target and unpadded data for the even-length target. The client follows the first link and rejects the second context.

## Standalone client scenario coverage

Samba 4.22.10 ran all 35 named Go cases successfully at the default balance. The managed Samba profile passed from SMB 2.0.2 through 3.1.1. The managed client also passed its SMB 3.0 profiles against the pinned Go server and the managed disk host. [Managed interop entry point](ClientTests.cs) · [Go suite inventory](Reference/reference-suite.json)

The authenticated example workflow compares the pinned Go and packaged .NET clients against both hosts and Samba across five dialects. It records the first failed stage, byte validation, cleanup, and applicable signing and encryption policies for each pairing. [Per-dialect comparison and runner](Reference/dialect-matrix.md)

| Go case | Managed exercise |
| --- | --- |
| `TestReaddir` | `OpenAsync` and paged `ReadDirectoryAsync` / `ReadDirectoryNamesAsync`. The fixtures cover empty, final partial and exhausted pages, and both cached reads and page-fetch errors after `CloseAsync`. |
| `TestFile` | `CreateAsync`, `Name`, sequential and positional I/O, `SeekAsync`, `StatAsync`, and truncate. The Samba runner checks a short read from the end and zero at EOF. The pinned hosts return the same short `FILE_ALL_INFORMATION` record to both clients. |
| `TestSymlink` | `CreateSymbolicLinkAsync`, `LstatAsync`, `ReadLinkAsync`, and opening through a link. The Samba runner verifies root-relative targets and the SMB 3.1.1 context validation behavior. |
| `TestIsXXX` | Exclusive-create collision, missing file, read-only file and share, ordinary cancellation, and expired deadline. `SmbFileErrors.IsExist`, `IsNotExist`, `IsPermission`, and `IsTimeout` classify the returned error. The deadline fixtures check the top-level error from dial, read, seek, and close. The package consumer also checks nested path, link, and transport errors against Go’s `os.IsTimeout` rules. |
| `TestRename` | `RenameAsync` and readback at the new name. |
| `TestChtimes` | `SetTimesAsync` and stat round-trip of the modification time. The loopback fixtures also compare raw access and modification timestamps. |
| `TestChmod` | Open-handle `ChmodAsync` and `StatAsync` verify the transition from writable to read-only on Samba. |
| `TestListSharenames` | `ListShareNamesAsync` over `IPC$`. Samba and the current managed server return their configured names. The pinned Go server returns an empty result to both clients. |
| `TestServerSideCopy` | `WriteToAsync` copies between SMB files on Samba and the integration fixture reads back the destination. Offline cases cover `ReadFromWithResultAsync`, `WriteToWithResultAsync`, and the stream-copy fallback. |
| `TestRemoveAll` | `RemoveAllAsync` removes nested files and directories. The focused offline case covers EOF after the last child has disappeared. |
| `TestContextError` | The paired live replay verifies all 39 canceled calls and teardown on authenticated SMB 3.0 shares. Loopback checks also cover the throwing APIs and cancellation before and during negotiation. [Live results and replay](Reference/named-filesystem-comparison.md#isolated-testcontexterror-replay) |
| `TestGlob` | `GlobAsync` verifies literal names, ranges, question marks, nested wildcards, ordering and empty results. |
| `TestDirFS` | `DirFS` with `OpenAsync`, `StatAsync`, `ReadDirectoryAsync`, and `ReadFileAsync` traverses rooted directories and retrieves nested files. The managed APIs expose directory reads for the application to compose into a walk. |
| `TestGlobFS` | `DirFS(...).GlobAsync` verifies relative results for literal and wildcard patterns, including nested results. |

A Samba 4.19.5 comparison exercised 940 combinations of share or directory root, glob pattern, and path normalization against go-smb2 v1.1.0 and the managed client. Results and errors agreed in 932 cases, including `DirFS("docs").Glob("/*.txt")`, which returned `\hello.txt` with one leading separator. In the other eight cases Go expanded the configured `notes[1]` root into a sibling named `notes1` and received a directory query error there. The managed view stayed within its configured root and returned no matches. The loopback fixture also checks the spelling of each directory opened for `/a*/*.txt` and the precedence of a failed directory read over a delayed pattern error. [Rooted glob checks](DirFsGlobTests.cs)

To reproduce the comparison on Linux, run the command below from the repository root with Python 3.10+, Docker, Go with the 1.22.2 toolchain, the .NET 10 SDK, and the Ubuntu Samba 4.19.5 image. The runner verifies the pinned Go source, builds a consumer of the local managed packages, and seeds a read-only share. It generates the original queries from 47 patterns, ten roots and two normalization modes. SHA-256 digests verify the ordered inputs and the Go results. Each managed result is checked individually. [Runner and input matrix](Reference/run-glob-reference.py) · [Build the Samba image](../../docs/interop/Linux/kernel-cifs.md#reproduction)

```sh
python3 tests/Smb.Client.Tests/Reference/run-glob-reference.py kernel-cifs-samba:4.19.5
```

The eight offline root cases map to `SmbPath` and mount parsing (`TestBase`, `TestDir`, `TestValidateMountPath`, `TestSimplifyPattern`, `TestMatch`), the partial-stream copy fixtures (`TestCopyBufferPartialRead`), and the separately maintained crypto suites (`TestSign`, `TestKDF`). The remaining 13 named cases run in the Go internal crypto, NTLM and SPNEGO packages. [Managed path and packet checks](ClientTests.cs) · [Glob and RPC checks](HelperTests.cs) · [Copy checks](CopyResultTests.cs) · [Cancellation checks](DeadlineTests.cs)

### Nil and empty glob results

By default the 940-case Samba probe maps Go nil results to an empty JSON list. The scripted SMB 2.1 peer checks the raw Go slice and the managed `GlobOrNullAsync` result in seven cases each on a share and its `DirFS("docs")` adapter. [Pinned Go fixture](Reference/glob-shape_test.go) · [Managed fixture](DirFsGlobTests.cs)

| Peer behavior | Go result | `GlobOrNullAsync` result |
| --- | --- | --- |
| Literal lookup reports `STATUS_OBJECT_NAME_NOT_FOUND` | Nil | Null |
| Empty directory listing or all listed names fail the pattern, followed by `STATUS_NO_MORE_FILES` | Nil | Null |
| Relevant directory query reports `STATUS_NO_SUCH_FILE`, including after an earlier sibling matched | Empty slice | Empty list |
| The wildcard directory prefix itself yields an empty slice and there are no directories to search | Nil | Null |
| Two names match the pattern | Sorted paths, relative on DirFS | Same paths |

The managed fixture also verifies that `GlobAsync` returns a non-null list, both entry points enforce rooted containment, and the nullable API still reports bad patterns and directory read errors.

The packaged Samba replay with `--preserve-shape` matched 916 of 940 raw results. In the bracketed-root cases, containment accounts for the eight previously observed directory read errors and 16 additional cases where Go returned an empty slice after looking in the sibling. The managed view returned null in those 24 cases. The runner checks the raw Go results against a separate digest.

```sh
python3 tests/Smb.Client.Tests/Reference/run-glob-reference.py --preserve-shape kernel-cifs-samba:4.19.5
```

From a disposable checkout of pinned go-smb2 v1.1.0, use the repository's absolute path as `port_root`.

```sh
mkdir -p cmd/glob-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/"{generate-read-file.go,file-close_test.go,directory-page-error_test.go,glob-shape_test.go} cmd/glob-oracle/
GOTOOLCHAIN=go1.22.2 go test ./cmd/glob-oracle -run '^TestGlobResultShape$' -v -count=1
```

Run the managed fixture from the port with `dotnet run --project tests/Smb.Client.Tests -c Release`.

### Peer-granted credit limits

With a top-level `"max_credit_balance": 1` in `client_conf.json`, the pinned Go suite on Samba 4.22.10 at SMB 3.0 returned 27 passes and eight `STATUS_INVALID_PARAMETER` failures. `TestReaddir`, `TestDirFS`, `TestGlobFS`, `TestRemoveAll`, and `TestGlob` failed at QUERY_DIRECTORY, `TestFile` and `TestChmod` failed at QUERY_INFO, and `TestSymlink` failed at GET_REPARSE_POINT. At `23b57be`, the managed Samba profile used bounded windows and passed the corresponding operations at every dialect from SMB 2.0.2 through 3.1.1. The wire fixture checks both sizing modes as a client configured for up to 16 credits retains its initial grants and receives one or two credits on subsequent replies. [Managed wire checks](ResponseBufferTests.cs) · [SMB credit calculation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/18183100-026a-46e1-87a4-46013d534b9c)

The paired replay at `de2e333` ran 30 signed NTLMv2 workflows on Samba 4.22.10 with encryption off. It compared pinned go-smb2 v1.1.0 and a fresh NuGet consumer at local credit limits 1 and 128 for SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1. The managed probe used a newly constructed `Dialer` with `UseNegotiatedFileOutputSizes` untouched, then repeated each profile with the option set to `false`. The results below apply to directory enumeration, open-handle stat and `FSCTL_GET_REPARSE_POINT`. Samba advertised 8 MiB for transactions from SMB 2.1 through 3.1.1 and 64 KiB at SMB 2.0.2. [Replay runner](Reference/run-file-output-sizes.py) · [Original three-profile header capture](Reference/file-output-sizes-samba.txt)

| Client and session | Output bytes | Credit charge / requested / granted | Results |
| --- | ---: | --- | --- |
| Both clients in all modes, SMB 2.0.2 at either local limit | 65,536 | 1 / 1 / 1 | All three operations succeeded. |
| Pinned Go and managed default, SMB 2.1 through 3.1.1 at local limit 1 | 1,048,576 | 1 / 1 / 1 | All three operations returned Samba's `STATUS_INVALID_PARAMETER` (`0xc000000d`). |
| Managed with `UseNegotiatedFileOutputSizes = false`, SMB 2.1 through 3.1.1 at local limit 1 | 65,536 | 1 / 1 / 1 | All three operations succeeded. |
| Both clients in all modes, SMB 2.1 through 3.1.1 at local limit 128 | 1,048,576 | 16 / 16 / 31 | All three operations succeeded. |

The fixed-size operations also matched. `SmbFile.SeekAsync` with `SeekOrigin.End` requested 24 bytes, `SmbFile.StatFileSystemAsync` requested 32, and `SmbShare.ChmodAsync` requested 40. The earlier Go `TestChmod` failure occurred in the subsequent `File.Stat` call. `SmbShare.CreateSymbolicLinkAsync` requested zero bytes of output. `SmbFile.WriteToAsync` between handles on the same share requested 32 bytes for the resume key and 24 for `FSCTL_SRV_COPYCHUNK`, and the copied bytes matched. `SmbShare.StatAsync` returned path metadata from CREATE and CLOSE. All sessions completed signed TREE_DISCONNECT and LOGOFF, removed both temporary entries and preserved the seeded directory and file contents. [Managed package consumer](Reference/FileOutputSizes.cs.txt) · [Pinned Go probe](Reference/probe-go-file-output-sizes.go)

The scripted peer also checks successful replies as the charge falls from six to one, rejection of oversized SET_INFO input, rejection of truncated QUERY_INFO data and a READ reply exceeding its one-credit window while the caller's buffer remains intact. At `5932a74`, the Release build, all nine Linux SMB suites and the distribution verifier passed. The verifier checked seven packages, three independent package consumers and both host publish layouts. [Managed peer checks](ResponseBufferTests.cs) · [Distribution verifier](../packaging/verify.py)

To replay the comparison on Linux, use Python 3.12+, the .NET 10 SDK, Go 1.22.2 and Podman. The runner verifies the Go module ZIP, restores the consumer from an isolated NuGet feed and creates a disposable loopback Samba share.

```sh
capture=$(mktemp -d)
python3 tests/Smb.Client.Tests/Reference/run-file-output-sizes.py "$capture/file-output-sizes.txt"
```

## Pinned go-smb2 suite against both servers

The unmodified go-smb2 suite at `82da9adcf15307deb147fbe4a0732d0e0b657e2c` produced **22 passes, 13 failures, and zero skips** against both the Go server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and the managed host at `5c411e39fc571bc8919e81a91905a2150ed05f30`. All 35 named outcomes, per-test diagnostics, and filesystem snapshots matched. The same client suite passed all 35 tests in the existing Samba 4.22.10 control. The Samba client independently reproduced the directory-create collision, failed nested wildcard listing, and empty share enumeration against both servers. [Named JSON results](Reference/reference-suite.json) · [Samba and reverse-direction evidence](../../docs/upstream-baseline.md#samba-fixture-and-observations) · [Managed interoperability evidence](../../docs/upstream-baseline.md#c-interoperability-checks)

A replay with the managed host at `7ee4f92` reproduced all 35 outcomes, 33 supplemental observations, and both filesystem snapshots from the checked-in comparison.

At `fdcb697`, all named outcomes and diagnostics again matched on both project disk and memory hosts. The memory replay verified the same leftover names against the historical revision. Samba passed all 35 ordinary cases and reproduced the SRVSVC signing failure under both required-signing policies. [Per-case results and cleanup](Reference/named-suite-fdcb697.md)

Run from the repository root on Linux with Python 3.12+, Git, Go with the 1.26.0 toolchain, and the .NET 10 SDK. Pass two Git repositories containing the pinned Go commits and a new output directory.

```sh
scratch=$(mktemp -d)
python3 tests/Smb.Client.Tests/Reference/run-go-reference-suite.py \
  /path/to/go-smb2 /path/to/go-smb-server \
  "$scratch/go-client-reference-5c411e3" \
  --managed-revision 5c411e3
```

The runner builds from three Git archives and supplies only `client_conf.json` in the client's source tree. It runs `go test -count=1 -json -timeout=60s ./...` against each host and preserves both raw event streams alongside the comparison. The recorded run used Go 1.26.0, .NET SDK 10.0.114, Linux x86-64, and ext4. The suite selected SMB 3.0 and NTLMv2 for `WORKGROUP\alice`, with signing and encryption optional. Both public `multi-share` hosts exported fresh `documents`, `media`, and `scratch` directories on ephemeral loopback ports. The upstream harness mounts `documents` and `media`. Samba's second share was read-only. Both public hosts provide a writable second share, which the pinned suite only mounts and unmounts. `Example` provides sample code with an ordinary comment. Go executes examples as tests when they include an `Output:` directive. [Pinned test configuration and setup](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/smb2_test.go#L28-L144) · [Pinned example](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/example_test.go)

`TestContextError` passed over both connections. Twelve live tests stopped at their first `Mkdir` with `file already exists`, leaving twelve empty directories in `documents` on each server. The client's `Mkdir` sends `FILE_CREATE` with `FILE_DIRECTORY_FILE`. The Go backend creates the directory and then attempts an exclusive create of the same path. The managed backend creates the directory and then reports the collision from its disposition check. [Client Mkdir](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L341-L369) · [Go directory open and flags](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L171-L208) · [Managed directory open](../../src/Smb.Server/Vfs/LocalBackend.cs#L44-L56)

`TestListSharenames` hardcodes `tmp` and `tmp2` from its Samba fixture in addition to `IPC$`. In this historical replay, the independent probe returned an empty array with no error on both hosts and read identical content from `media` over its direct mount. The pinned Go server still puts a zero where the client decoder reads the entry count. The current managed encoder returns the populated list. [Pinned share assertion](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/smb2_test.go#L581-L602) · [Go response layout](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/pipe.go#L279-L305) · [Managed response layout](../../src/Smb.Server/Vfs/Srvsvc.cs)

A separate loopback comparison registered 80 disposable disk shares named `dept-000` through `dept-079`. Both servers returned a 56-byte BIND_ACK and a 4,932-byte enumeration reply in successful PIPE_TRANSCEIVE responses. Their RPC payloads matched after clearing the call IDs. The managed client initially rejected the enumeration reply because it exceeded the 4,280-byte continuation READ window. After the fix, both clients returned the expected empty list on both hosts and read the marker file through a direct mount of `dept-079`. The managed regression also checks that a truncated reply fails. [Managed client receive path](../../src/Smb.Client/SmbSession.ShareNames.cs) · [Regression](ResponseBufferTests.cs)

The offline peer also reproduces the three RPC fragment sizes seen on native Windows Server 2022 and 2025. A 1,024-byte IOCTL prefix is followed by READ replies of 3,256, 4,280 and 108 bytes. A synthetic name spans both RPC boundaries so the test checks the reassembled contents through `ListShareNamesAsync`. The live Windows comparison enumerated 65 fixture shares and three built-in shares. [Windows results](../../docs/interop/windows-release-ca8fd93.md#native-windows-smb-server)

The supplemental operation probe runs on separate shares with a few directories and files seeded locally. The two hosts returned identical observations and left identical disk contents. This comparison found no managed-only difference in the operations exercised. [Supplemental probe](Reference/probe-go-reference-operations.go)

| Operation | Shared result on Linux |
| --- | --- |
| Bulk transfer, rename, copy, seek, truncate and flush | A 5,400,000-byte file with a Unicode name survived upload, download, rename, and copy with the same SHA-256. Seeking to end reported 5,400,000 bytes. The truncated destination contained the expected four bytes and FLUSH returned success. Both IOCTL dispatchers report the resume key request as unsupported for a valid file handle, so the client copies through buffered reads and writes. [Go IOCTL dispatch](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/lock_ioctl.go#L107-L140) · [Managed IOCTL dispatch](../../src/Smb.Server/ServerCommands.cs#L678-L704) · [Client copy fallback](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1860-L1877) |
| Open-handle and path metadata | `File.Stat` rejected the `FILE_ALL_INFORMATION` response. Both hosts encode an 84-byte record and the pinned client requires at least 96 bytes. `Share.Stat` and `Share.Lstat` returned the expected name and size. [Go encoding](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/fileops.go#L449-L456) · [Managed encoding](../../src/Smb.Wire/WireResponses.cs#L69-L76) · [Client length check](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/internal/smb2/fscc.go#L495-L503) |
| Time and mode changes | The requested access and modification times appeared on disk. `Chmod(0444)` returned success and the disk file stayed `0644`. The client sets the read-only bit `0x01`, while both backends apply a mode change for `0x02`. [Client attributes](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1568-L1584) · [Go SetInfo](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L235-L263) · [Managed SetInfo](../../src/Smb.Server/Vfs/LocalBackend.cs#L424-L450) |
| Nested put, get, list, glob, and deletion | The client read back `nested\transferred.txt` by SMB name and removed it. The retained `nested\kept.txt` appeared at the share root with a literal backslash. Listing and globbing inside `nested` saw only the file seeded there locally. Removing a seeded nonempty directory tree removed the tree from disk. Both local backends treat `/` as the filesystem separator on Linux. [Go path mapping](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L115-L124) · [Managed path mapping](../../src/Smb.Server/Vfs/LocalBackend.cs#L178-L199) |
| Root-level relative symlink | Both hosts returned `STATUS_NOT_SUPPORTED` for `FSCTL_SET_REPARSE_POINT`. The client removed the placeholder, and `Readlink` reported the missing link. [Client reparse request and cleanup](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L569-L602) · [Go IOCTL dispatch](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/lock_ioctl.go#L107-L140) · [Managed IOCTL dispatch](../../src/Smb.Server/ServerCommands.cs#L678-L704) |

The comparison runner exits with an error if the servers differ on any named case, diagnostic, operation probe or resulting file snapshot. It also rejects a live test skipped because the upstream client could not open its configuration file. It retains both event streams for diagnosis.

### In-memory hosts

A separate Linux run used the public Go `examples/mem-backend` and managed `mem-backend` host at `29fd4d4`. Each started with an empty share. The original 35 go-smb2 cases produced identical named outcomes and diagnostics on both hosts after normalizing Go process IDs. Rename, modification-time updates, copy with content verification, recursive removal and context cancellation all passed.

| Result per host | Cases |
| --- | --- |
| 26 passed | The 21 offline cases and `TestRename`, `TestChtimes`, `TestServerSideCopy`, `TestRemoveAll`, `TestContextError` |
| 8 failed | `TestDirFS`, `TestGlobFS`, `TestReaddir`, `TestFile`, `TestIsXXX`, `TestChmod`, `TestListSharenames`, `TestGlob` |
| 1 skipped | `TestSymlink` reached the upstream test's explicit skip for unsupported reparse points |

To repeat, start each host with a fresh instance on loopback. Use `go run ./examples/mem-backend -addr 127.0.0.1:1445` from the Go server archive or `dotnet run -c Release --project src/Smb.Host -- mem-backend --addr 127.0.0.1:1445` from the managed repository. Use the `client_config` object from the [disk reference results](Reference/reference-suite.json) as `client_conf.json` in the pinned Go client archive, substituting port 1445, the example's `WORKGROUP\guest` account with an empty password, and `share` for both mounts. Run `GOWORK=off GOTOOLCHAIN=go1.26.0 go test -count=1 -json -timeout=90s ./...` once per host. The test hardcodes the names `IPC$`, `tmp` and `tmp2` in its enumeration assertions. Both hosts returned an empty list.

## Pinned Go public API inventory

From this repository root, set `go_checkout` to an unmodified checkout of go-smb2 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. With Go 1.22 or later, the AST tool prints the root package declarations, including alias targets. Run this Bash command to check the [client API table](../../src/Smb.Client/README.md#reference-api) against the inventory.

```bash
set -o pipefail
inventory=$(go run tests/Smb.Client.Tests/Reference/list-public-api.go "$go_checkout")
diff -u \
    <(printf '%s\n' "$inventory" | cut -f2 | sed 's/ = .*//' | LC_ALL=C sort) \
    <(awk -F '|' '
        /^\| go-smb2 v1.1.0 \|/ { table = 1; next }
        table && !NF { exit }
        table {
            n = split($2, names, "`")
            for (i = 2; i <= n; i += 2) print names[i]
        }
    ' src/Smb.Client/README.md | LC_ALL=C sort)
```

Run the AST tool with `-go115` before the checkout argument to apply the Go 1.15 release tags. The resulting inventory omits `Share.DirFS`.

## Pinned Go packet vectors

The offline runner compares encoded bytes and decoded field values against `Reference/client-packets.tsv`. Regenerate it from a disposable checkout of go-smb2 v1.1.0 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. Assign the absolute path of this repository to `port_root` before running these commands from the Go checkout.

```sh
mkdir -p cmd/client-vectors
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-client-packets.go" cmd/client-vectors/main.go
GOTOOLCHAIN=go1.26.0 go run ./cmd/client-vectors > "$port_root/tests/Smb.Client.Tests/Reference/client-packets.tsv"
```

The client constant table can be regenerated from the same checkout.

```sh
mkdir -p cmd/client-constants
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-client-constants.go" cmd/client-constants/main.go
GOTOOLCHAIN=go1.26.0 go run ./cmd/client-constants > "$port_root/tests/Smb.Client.Tests/Reference/client-constants.tsv"
GOTOOLCHAIN=go1.26.0 go run ./cmd/client-constants csharp > "$port_root/src/Smb.Client/ClientWireConstants.cs"
```

## Pinned Go whole-file read vectors

`Reference/read-file.tsv` records READ offsets, lengths, and credit charges from `Share.ReadFile` running against a scripted SMB 2.1 peer. Both peers verify synthetic NTLM credentials and check that the client opens the existing file for reading. The managed loopback test replays the peer replies and compares requests, return values, and the hash of returned bytes, including partial data on errors.

The public result comparison exercises five outcomes through each of `Share.ReadFile` and rooted `DirFS.ReadFile`. It checks a failed open, empty EOF, immediate read denial, denial partway through the first logical window, and denial in a later window followed by a failed CLOSE. Only the last case returns a three-byte prefix. The [managed consumer](../Smb.Client.Consumer.Tests/ClientConsumerTests.cs) checks the corresponding data, operation, normalized path, status and wire requests, and exercises canceled share and per-call tokens. Run it with `dotnet run --project tests/Smb.Client.Consumer.Tests -c Release`. The [packaging verifier](../packaging/verify.py) also reads a four-byte file through the packaged share and checks the missing-file result through DirFS after deletion.

Run the Go comparisons from a disposable copy of the pinned go-smb2 v1.1.0 module.

```sh
mkdir -p cmd/read-file-vectors
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" cmd/read-file-vectors/main.go
cp "$port_root/tests/Smb.Client.Tests/Reference/read-file-results_test.go" cmd/read-file-vectors/
GOTOOLCHAIN=go1.26.0 go test -race -count=5 -run '^TestReadFileResults$' ./cmd/read-file-vectors
GOARCH=386 CGO_ENABLED=0 GOTOOLCHAIN=go1.26.0 go run ./cmd/read-file-vectors > read-file-386.tsv
GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=go1.26.0 go run ./cmd/read-file-vectors > read-file-amd64.tsv
cmp read-file-386.tsv read-file-amd64.tsv
cmp read-file-386.tsv "$port_root/tests/Smb.Client.Tests/Reference/read-file.tsv"
```

On 2026-11-26, Go 1.26.0 on Linux 386 and amd64 produced identical traces for all 35 READs across 16 cases. .NET 10.0.14 matched them in a self-contained Windows x86 process under a disposable Wine 10.0 prefix and on Linux x64.

With advertised sizes of 510, 511, and 512 bytes, the first READ lengths were 512, 512, and 513 bytes. A 65,535-byte advertisement used one credit for 65,536 bytes even with two credits available. A 65,536-byte advertisement produced first READs of 65,536 bytes with one credit and 65,537 bytes with two credits. Both then requested 65,534 bytes at offset 3. The signed-overflow fixture advertised `Int64.MaxValue` and sent 512- and 510-byte READs at offsets 0 and 2.

The native capacity boundary used a separate allocation-free check. The Go probe compiled the `intSize` and `maxInt` constants and the sizing statements from `Share.ReadFile` before `make`, with the file size supplied as an `int64`. The managed runner calls its production sizing helper directly. These checks sent zero SMB requests. On 32-bit, the capacity is 2,147,483,646 for size 2,147,483,645 and caps at 2,147,483,647 for sizes 2,147,483,646 through `Int64.MaxValue - 1`. Before this fix, the managed x86 check returned 2,147,483,648 at size 2,147,483,647. Both runtimes add the EOF byte before applying the 512-byte minimum and the native cap. The separate managed excessive-hint regression also sends two 65,536-byte READs with one credit at size `Int64.MaxValue - 1`, using a small returned payload. [Wire traces](Reference/read-file.tsv) · [Managed checks](ResponseBufferTests.cs)

For signed metadata sizes below `Int32.MinValue`, Go 386 narrows the size plus one to 32 bits before applying the 512-byte minimum. For example, size `-4,294,966,273` gives a 1,024-byte initial window on x86 and a 512-byte window on x64. Both managed processes reproduced this result in allocation-free comparisons with the pinned Go calculation.

## Pinned Go file close

Run the close oracle from a disposable go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. It uses the read fixture's synthetic SMB peer over `net.Pipe`. [Go close oracle](Reference/file-close_test.go)

```sh
mkdir -p cmd/file-close-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-close_test.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-metadata-after-close_test.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-seek-sync_test.go" cmd/file-close-oracle/
GOTOOLCHAIN=go1.26.0 go test ./cmd/file-close-oracle \
    -run '^(TestFile(Close(DuringRead)?|ReadEof|MetadataAfterClose|SeekAndSyncAfterClose)|TestAbandonedFileClose)$' -v -count=1
GOTOOLCHAIN=go1.26.0 go test -race -count=5 -v ./cmd/file-close-oracle \
    -run '^TestFileMetadataAndCopyWaitingForCredit$'
```

| Go operation | Result observed against the scripted peer |
| --- | --- |
| First close | Success after one CLOSE for the open handle. |
| File collected while its share is active | Both clients sent CLOSE with the original file ID, including when an earlier explicit CLOSE returned `STATUS_ACCESS_DENIED`. |
| Repeated close, including with a canceled context | `*os.PathError` with `Op` equal to `close`, `Path` equal to `remote.bin`, and `Err` equal to `os.ErrInvalid`. No additional CLOSE. |
| Failed close followed by a retry | `*os.PathError` with `Err` equal to `os.ErrPermission`. The retry sends CLOSE for the same handle and succeeds. |
| Close on an open handle with a canceled context | `*os.PathError` wrapping `*smb2.ContextError` with `Err` equal to `context.Canceled`. No CLOSE. The test disconnects the tree for cleanup. |
| Normal `ReadFile` cleanup | One CLOSE after EOF. |
| `WriteFile` CLOSE fails after a successful WRITE | A `close` path error. A prior WRITE failure takes precedence. |
| Sequential I/O with an already canceled share context | Empty I/O completes locally. A canceled nonempty WRITE moves the position back by one. |
| Transport closure during a file read | The clients return zero bytes and a `read` path error wrapping the transport error. EOF between frames or immediately after the four-byte header wraps the shared EOF. EOF partway through a header or payload wraps the shared unexpected EOF. All four fixtures check the exact cause and preserve the file position and destination bytes. |

The managed loopback case covers the explicit close error, concurrent closes and disposal, failure and retry, per-call cancellation, and synchronous and asynchronous disposal. An explicit close on an open handle with a canceled share context returns a path error carrying the original cancellation token and sends no CLOSE. Disposal can then release that handle. Run it with `dotnet run --project tests/Smb.Client.Tests -c Release`. [Managed close test](FileCloseTests.cs)

The standalone CLOSE and READ fixtures use a five-byte temporary file and hold the READ reply at offset 1. Both clients complete explicit CLOSE with the original file ID before the peer releases READ. A successful two-byte READ advances the position to 3. A READ that returns `STATUS_INVALID_HANDLE` reports zero bytes and leaves the position at 1. A new Go `Read` or managed `ReadWithResultAsync` uses a zero file ID after CLOSE. When the peer denies CLOSE, the held READ still completes and both a subsequent READ and the CLOSE retry use the original ID. The retry also completes while the subsequent READ reply is held. At `dbba70b`, the managed fixture timed out waiting for the first CLOSE while READ was held. [Go fixture](Reference/file-close_test.go) · [Managed fixture](FileCloseTests.cs)

A four-byte read or write with a two-byte negotiated limit sends its second request at offset 3 when it starts at offset 1. If explicit CLOSE succeeds while the first response is held, the second request carries a zero file ID. When the peer returns `STATUS_INVALID_HANDLE`, the read reports zero and retains `bc..` in the buffer with the file position still at 1. The write reports −1 and moves the position to 0. When CLOSE is denied, both chunks use the original file ID, transfer four bytes in total, and finish at position 5. A separate one-credit case checks that a positional write waiting for credit also sees a completed CLOSE before sending. [Go fixture](Reference/file-close_test.go) · [Managed fixture](FileCloseTests.cs)

Managed `CloseAsync` serializes CLOSE calls on the same handle. The fixture cancels a second CLOSE queued behind the first and a sequential READ queued behind the held READ. Both report their caller's cancellation without sending requests and can be retried. Go uses the opening share's context and has no per-call token or CLOSE queue. Managed stream disposal waits for the active sequential READ and rejects further I/O after disposal. The managed READ loop captures the file ID for the whole call, while Go resolves it again for each wire chunk. The held-reply comparison covers single-chunk READs.

After a successful close, Go's public `File.Stat`, `Statfs`, `Truncate`, and `Chmod` sent QUERY_INFO or SET_INFO with all 16 file ID bytes set to zero. Each returned an `os.PathError` with its operation and file path when the peer replied with `STATUS_INVALID_HANDLE`. Successful replies returned the supplied file and volume metadata or completed the update. `Chmod` queried basic information first. When that query succeeded, its SET_INFO request used the same zero ID and a SET_INFO failure surfaced as a `chmod` path error. A negative truncate returned `os.ErrInvalid` locally.

At `ba894ae`, the four managed calls threw `ObjectDisposedException` after an explicit close and sent no metadata requests. The managed regression now checks the peer's results, statuses and zero IDs, the original ID on open handles, and the local errors from stream length and disposal. [Go metadata fixture](Reference/file-metadata-after-close_test.go) · [Managed metadata fixture](FileMetadataAfterCloseTests.cs)

The peer holds the only credit with a positional READ and lets CLOSE complete after a handle stat, truncate, or same-share copy starts. It grants no credit until it replies to READ. After successful CLOSE, both clients send zero file IDs in QUERY_INFO, SET_INFO, and the copy's resume-key IOCTL. The peer returns `STATUS_INVALID_HANDLE`, which appears in the stat and truncate path errors and the copy link error. After denied CLOSE, both clients send the original ID, return the supplied stat size, complete the truncate, or copy seven bytes with one COPYCHUNK. [Go oracle](Reference/file-metadata-after-close_test.go) · [Managed regression](FileMetadataAfterCloseTests.cs)

The managed fixture verifies the signed requests against the NTLM session key. It also checks that the stat still advertises the negotiated 1 MiB output window with a one-credit charge and that a queued stat reports the original per-call cancellation token. Running each fixture case independently against the managed implementation at `b6b8db0` showed that all three commands sent `01000000000000000200000000000000` after successful CLOSE. [Managed regression](FileMetadataAfterCloseTests.cs)

The same credit-wait fixture checks `File.Sync` and `SmbFile.SyncAsync`. Both capture the original file ID before waiting for the outstanding READ to release its credit. If CLOSE succeeds during the wait, the later FLUSH still carries that ID and reports the peer’s `STATUS_INVALID_HANDLE` as a `sync` path error. If CLOSE is denied, FLUSH succeeds and the subsequent CLOSE retry uses the original ID. [Paired fixture](Reference/file-metadata-after-close_test.go)

At `89b1385`, go-smb2 and C# opened a regular file read/write and issued the four metadata calls before and after closing it. Both repository hosts returned `STATUS_INVALID_HANDLE` (0xC0000008) for each closed-handle call. Samba 4.22.10 with required signing returned `STATUS_FILE_CLOSED` (0xC0000128) for all four. Both clients preserved the peer’s status, operation and path in every case.

While the handle was open, all four calls succeeded on Samba. On each repository host, both clients rejected the file-stat reply as an invalid response and received `STATUS_INVALID_PARAMETER` from the volume-stat query. Truncation and chmod succeeded on all three hosts. Inspection of the share confirmed that truncating the twelve-byte file to five bytes retained exactly `Hello`.

The seek and sync fixtures check QUERY_INFO for 24 bytes of file standard information and FLUSH, using the original file ID before close and a zero ID after close. A failed end-relative seek preserves the previous position. A successful seek uses the returned end-of-file value, and either FLUSH result leaves the position intact. The fixtures check cancellation of the opening share context. The managed fixture also exercises per-call cancellation, late replies, and the stream members after close and disposal. [Go seek and sync fixture](Reference/file-seek-sync_test.go) · [Managed seek and sync fixture](SeekTests.cs)

On Linux, the pinned Go and managed clients each opened a 12-byte file on both repository hosts. Seeking two bytes back from the end returned position 10 and sync succeeded. After close, the end-relative seek returned `STATUS_INVALID_HANDLE` (0xC0000008), sync succeeded, and the position remained 10 in all four pairings.

## Explicit share unmount

The pinned Go and managed clients each mounted a share over NTLMv2 and SMB 3.0, called explicit unmount twice on that share, and called it again through an active context view. The Go host at `d07dc723`, the managed host at `b42c3de`, and Samba 4.22.10 each returned success for the first TREE_DISCONNECT and `STATUS_NETWORK_NAME_DELETED` (`0xC00000C9`) for both repeats. The loopback trace showed three signed TREE_DISCONNECT requests per client. A pre-canceled view returned cancellation without sending a request both before and after the first success. At `b42c3de` the managed client sent only the first request and returned success locally for the two repeats. The updated client reports the peer's status on both repeats. Disposing the original share and a canceled view afterward adds no requests.

The scripted peers also accept a repeated disconnect, reject a request with access denied, and send a malformed success reply. The fixtures check cancellation and deadline expiry before sending, cancellation while waiting, and retry after a late reply. The managed fixture also checks per-call cancellation, cleanup after a failed or canceled explicit call, and concurrent disposal. [Go oracle](Reference/share-unmount_test.go) · [Managed regression](ShareUnmountTests.cs)

After a successful explicit unmount, both scripted clients still send file and directory requests with the original session and tree IDs. The peer returns `STATUS_INVALID_PARAMETER` for open and mkdir, accepts a stat and a read, and returns `STATUS_NETWORK_NAME_DELETED` for a directory query. An invalid path takes precedence over an already-canceled context. Pre-cancellation and deadline expiry for valid paths send no request. Canceling a sent READ leaves the caller's buffer intact after a late reply. The managed fixture also checks that a queued request can proceed, replies for a different session are ignored, and disposal retains its local behavior.

On a disposable Samba 4.19.5-Ubuntu share over loopback with NTLMv2, SMB 3.0 and mandatory signing, Go v1.1.0 and the updated managed client each sent nine signed requests with the original tree and session IDs after a successful TREE_DISCONNECT. These were four CREATEs for open, stat, directory listing and mkdir, READ and WRITE on the existing file, QUERY_DIRECTORY on the existing directory, and two more CREATEs. Samba returned signed `STATUS_NETWORK_NAME_DELETED` (`0xC00000C9`) on all nine. The clients reported invalid-path, pre-cancellation and deadline errors without sending requests. For one of the final CREATEs, a loopback relay held Samba's original reply for 700 ms and the caller canceled after 300 ms. Both clients reported cancellation and accepted the status from the following CREATE. LOGOFF succeeded in both sessions. At `2c4f08b`, the same managed probe sent zero tree requests after disconnect and returned its local `STATUS_NETWORK_NAME_DELETED` for valid paths, including canceled and expired calls.

From a disposable checkout of go-smb2 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, set `port_root` to the managed repository's absolute path and run the oracle.

```sh
mkdir -p cmd/share-unmount-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/"{generate-read-file.go,file-close_test.go,share-unmount_test.go} \
    cmd/share-unmount-oracle/
go test -v -count=1 -run '^(TestShareUnmount|TestShareOperationsAfterUnmount)$' ./cmd/share-unmount-oracle
```

Run the managed cases with `dotnet run --project tests/Smb.Client.Tests -c Release`.

## Standalone file I/O results

The Go and managed loopback scenarios check protocol EOF, successful empty and short reads, EOF and access errors after a completed chunk, and the bytes retained in the destination buffer. They also check invalid offsets, short and zero-count write retries, disk-full errors, the sequential position, and zero file IDs after explicit close. The managed cases also cover disposal, per-call cancellation, and the distinction between SMB EOF and transport EOF. [Go fixture](Reference/file-io-results_test.go) · [Managed fixture](FileIoResultTests.cs)

`Share.WriteFile` and `File.WriteString` retry a zero-byte WRITE acknowledgement with the same offset and bytes. The convenience-method fixtures verify the offsets and bytes after partial acknowledgements, the UTF-8 byte count from a string write, a zero file ID after explicit close, and the precedence of a write error over a later close error. The managed checks also verify that canceling an in-flight retry still closes the whole-file handle and that `Stream.WriteAsync` reports a zero-byte acknowledgement as an invalid response. [Go fixture](Reference/file-io-results_test.go) · [Managed checks](ResponseBufferTests.cs)

The same fixture checks buffered copies in both directions. A successful zero-byte SMB reply retries at the same offset. A later read or write error retains the count for completed writes and the reference file position.

Two independent SMB 2.1 peers advertise read/write limits of 5/7 and 4/3 bytes. `WriteTo` copies from the first connection to the second. Its five-byte reads split into three- and two-byte writes. `ReadFrom` copies in reverse. Its seven-byte buffer fills with four- and three-byte reads. Both clients send the same request offsets, sizes, and write payloads. Each copy writes `abcdefghijklm`, returns 13 bytes, and advances the source from 2 to 15 and the destination from 3 to 16. The final successful reads return three of five bytes for `WriteTo` and two of three for `ReadFrom`. A subsequent read at offset 15 reports SMB EOF. [Go fixture](Reference/copy-context_test.go) · [Managed fixture](CopyResultTests.cs)

The copy-after-close probe also checks cleared file IDs on READ, WRITE and the resume-key request. With `STATUS_INVALID_HANDLE`, both clients report a count of zero for buffered copies and `-1` for a server-side copy, with the corresponding path or link error. [Managed copy assertions](CopyResultTests.cs)

For a same-handle copy, both directions use one file ID for the resume-key request, the length query and COPYCHUNK. The scripted peer reports EOF at 11, so the clients request an 11-byte chunk from offset 3 to offset 11. A successful reply reports seven bytes copied. `STATUS_NOT_SUPPORTED` from COPYCHUNK returns `-1` with both paths naming the same file. In both cases the shared position is 11. When the resume-key request returns the same status, READ starts at offset 3, WRITE sends the two bytes at offset 5, and the final READ reports EOF at offset 7. The managed fixture also checks the `Stream.CopyToAsync` self-copy guard and verifies that a queued seek can proceed after the in-flight copy is canceled. [Go fixture](Reference/file-io-results_test.go) · [Managed fixture](CopyResultTests.cs)

With two independently opened handles on one share, the peer holds the source length reply while the destination seeks from 3 to 13. Go and the managed standalone methods send COPYCHUNK from source offset 2 to destination offset 13. The peer then holds the COPYCHUNK reply while the destination seeks to 23. The copy reports seven bytes, the source ends at EOF offset 7, and the destination stays at 23. The source serializes seeks through both held replies. The managed `Stream.CopyToAsync` control case queues both seeks and sends destination offset 3. Both fixtures close the two handles, disconnect the tree, and log off. The Go fixture uses a channel-backed pipe for the ordering of the destination seeks and the copy's position read. [Go fixture](Reference/copy-seek_test.go) · [Managed fixture](CopySeekTests.cs)

The directory adapter copy fixture uses a peer that supports COPYCHUNK. Go’s destination-side `ReadFrom` and managed `ReadFromWithResultAsync` copy two bytes from a `DirFS` source using READ, WRITE and the EOF READ. The source advances to 2 and the destination advances from 3 to 5. Source-side `WriteTo`, Go `io.Copy`, managed `CopyToAsync` and a direct share source passed to `ReadFrom` use the resume key, length query and COPYCHUNK. The destination stays at 3 in those cases. Passing a `DirFS` destination to `WriteTo` uses buffered I/O. When that write is denied, both clients report zero bytes copied and a write path error, with the source at 2 and the destination at 2. [Go fixture](Reference/dirfs-copy_test.go) · [Managed fixture](CopyResultTests.cs)

The copy cancellation fixtures check the `-1` link error after an acknowledged COPYCHUNK batch, the count retained after buffered fallback, and each handle's position and error when a deadline expires in one of two views of the same tree. Ordinary stream cases cover an empty source, a partial SMB write acknowledgement, and a destination stream that accepts data after the SMB source's context is canceled. Managed checks cover per-call cancellation, late replies, retry and disposal. [Go fixture](Reference/copy-context_test.go) · [Managed fixture](CopyContextTests.cs)

From a disposable checkout of go-smb2 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, set `port_root` to the managed repository root and run the fixtures.

```sh
mkdir -p cmd/io-results-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/"{generate-read-file.go,file-close_test.go,file-offset_test.go,file-io-results_test.go,context-deadline_test.go,copy-context_test.go,copy-seek_test.go,dirfs-copy_test.go} cmd/io-results-oracle/
go test -v ./cmd/io-results-oracle
```

Run the managed cases with `dotnet run --project tests/Smb.Client.Tests -c Release`. Run `python3 tests/packaging/verify.py` for an independent NuGet consumer that exercises all five methods on a temporary, NTLM-authenticated loopback share and checks file cleanup. [Package verifier](../packaging/verify.py)

At `b42c3de`, go-smb2 and the five standalone C# result methods ran against pinned Go, the managed host and signing-required Samba 4.22.10. Each client wrote 1,048,601 bytes (byte `i` was `(17*i+3) mod 256`), overwrote four bytes starting two bytes before the 1 MiB boundary with `01 02 03 04`, and appended `é` as UTF-8. All six files had SHA-256 `bfa84619a91a6b5ba0c16f48d76a5d9b4426739e530c4dec90d279d8006247d9`. A read into an oversized buffer returned 1,048,603 bytes and preserved the three unused bytes. A subsequent nonempty read reported EOF, an empty read succeeded, and a seven-byte positional read starting three bytes from the end returned three without moving the position.

After explicit close, both clients reported zero bytes on a failed read and minus one on a failed write. The failed sequential write moved the position back one byte, and the failed positional write kept that position. The underlying status was `STATUS_INVALID_HANDLE` on the two repository servers and `STATUS_FILE_CLOSED` on Samba. The empty read succeeded locally in all six runs.

The same file I/O, seek and sync checks at `b42c3de` passed against the native file services on Windows Server 2022 (20348.587) and Server 2025 (26100.32230). Both clients ran inside each disposable guest against its local share using a dedicated local account. Windows returned `STATUS_FILE_CLOSED` for nonempty I/O, end-relative seek and sync after explicit close. Both the read buffer and the file on NTFS had the same respective hashes as the Linux runs. [Windows results](../../docs/interop/windows.txt)

The `37296c0` recheck reproduced those results on both native Windows shares with signed SMB 3.1.1 and added successful open-handle sync and same-handle server copy in both standalone directions. Each client reported 20 copied bytes at position 20 and left a 40-byte file containing two copies of the original payload. [Windows candidate evidence](../../docs/interop/windows-release-37296c0.md#signed-file-io-on-the-native-windows-server)

### Counted copy callbacks

The pinned Go 1.22.2 oracle and managed .NET 10.0.114 Release suite passed these cases on Linux x64. Their scripted peers used different chunk sizes and checked the actual READ offsets and WRITE payloads. [Go oracle](Reference/file-io-results_test.go) · [Managed checks](CopyResultTests.cs)

| Case | Pinned Go, two-byte chunks | Managed, four-byte chunks |
| --- | --- | --- |
| Full write followed by a one-byte prefix and an error | Count 3, source at 4, original writer error | Count 5, source at 8, original writer error |
| Full write followed by a one-byte prefix with no error | Count 3, source at 4, `io.ErrShortWrite` | Count 5, source at 8, `SmbErrors.ShortWrite` |
| Empty successful read followed by one chunk and an error | Count and position 2, original reader error | Count and position 4, original reader error |
| Empty successful read followed by one chunk and EOF | Count and position 2, success | Count and position 4, success |
| Reader returns its own error with message `EOF`, or wraps the shared EOF | Original error, both with zero bytes and with two bytes written | Original exception, both with zero bytes and with four bytes written |
| Reader reports data and an error, and SMB WRITE fails | Count 0, position 1, `write` path error with `STATUS_DISK_FULL` | Count 0, position 3, `write` path error with `STATUS_DISK_FULL` |

In the two short-write cases, the destination advanced by the reported count and retained the exact prefix (`abc` in Go and `this` followed by a space in .NET). Both clients returned the same shared error on repeated calls with the message `short write`. A caller-supplied error with the same message took precedence and retained its identity. The managed baseline allocated a new `IOException` with the message `The destination accepted fewer bytes than requested.`. The managed fixture also checks that the throwing conversion creates a fresh exception and that stream copies propagate their original errors.

The separately compiled NuGet consumer restored `Smb.Client` from a fresh feed and ran on an NTLM-authenticated loopback share. Its writer accepted the three-byte prefix `01 03 c3` with count and destination position 3 and source position 4. The consumer checked the shared instance on repeated short writes and the original instance when the writer supplied its own error with the same message. The reader returned three bytes with its own exception. A positional read confirmed those three bytes on disk with the last byte intact. [Package verifier](../packaging/verify.py)

The managed suite also checked that independent callback cancellation can be reported with data, per-call cancellation throws with its token, and malformed counts throw.

The earlier full packaging run passed all seven package checks, three NuGet consumers and two host publish layouts. The public API inventory matched all 112 pinned Go declarations. The earlier Go run also included the directory page-error, filesystem capacity, Chtimes, and metadata-after-close oracles. Remaining filesystem and metadata differences are recorded in the client package coverage. [Coverage](../../src/Smb.Client/REFERENCE-COVERAGE.md#filesystem-and-metadata-differences)

## Pinned Go file offset boundary

The pinned Go and managed clients both sent READ and WRITE offsets `0x7ffffffffffffffe` and `0x8000000000000000` for three-byte transfers with a two-byte negotiated limit. Positional I/O preserved position. Sequential I/O advanced to `-9223372036854775807`, and a subsequent operation failed because it started at a negative offset. Buffered copy in either direction reported two bytes and the negative-offset error on the next iteration. The server-side copy sent both second-chunk offsets with the high bit set and moved the source position to the reported EOF. The peers use synthetic file handles and simulate the server-side copy with control messages. [Go checks](Reference/file-offset_test.go) · [Managed checks](OffsetBoundaryTests.cs)

From a disposable go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, with `port_root` set to the managed repository's absolute path, run the reference checks.

```sh
mkdir -p cmd/offset-boundary-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-close_test.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-offset_test.go" cmd/offset-boundary-oracle/
GOWORK=off go test ./cmd/offset-boundary-oracle \
    -run '^(TestFileOffsetBoundary|TestServerCopyOffsetBoundary)$' -v -count=1 -timeout=20s
```

## Pinned Go directory iteration

Run `python3 tests/Smb.Client.Tests/Reference/run-client-example.py --directory-reads` from the repository root. On Linux x64, go-smb2 v1.1.0 (`82da9adcf15307deb147fbe4a0732d0e0b657e2c`, Go 1.22.2) and an independent NuGet consumer (.NET SDK 10.0.114) matched all 77 observations on the same temporary NTLM-authenticated disk share over signed SMB 3.0.2. The fixture verifies the Go module ZIP and restores the consumer from a fresh local feed. The first 38 observations check mixed name and metadata reads, entry sizes and order, and list edits. The other 39 observations distinguish nil and empty results while preserving the error. The relay counted 37 signed QUERY_DIRECTORY requests from each client. Each received 12 signed success replies, 13 `STATUS_NO_MORE_FILES` replies and 12 `STATUS_INVALID_HANDLE` replies. [Go fixture](Reference/client-example.go) · [NuGet consumer](Reference/DirectoryReadExample.cs.txt) · [Runner](Reference/run-client-example.py)

| Pinned Go API | Exhausted `n=1` | Exhausted `n=0` or `n=-1` | Failed page query |
| --- | --- | --- | --- |
| `File.Readdir` | Non-nil empty slice and `io.EOF` | Non-nil empty slice and nil error | Nil slice and `*os.PathError` |
| `File.Readdirnames` | Nil slice and `io.EOF` | Non-nil empty slice and nil error | Nil slice and `*os.PathError` |
| `DirFS.Open` file's `fs.ReadDirFile.ReadDir` | Nil slice and `io.EOF` | Non-nil empty slice and nil error | Nil slice and `*os.PathError` |

The EOF rows held on a fresh empty directory and after a request for nine entries returned the final five with nil error. For the failed-query rows, each API read `a.txt` and then closed the handle while `b.txt` through `e.txt` were buffered. Counts `5`, `0` and `-1` each returned nil with operation `readdir`, path `listing` and `STATUS_INVALID_HANDLE` (`0xC0000008`). A count of `4` still returned all four cached entries in order. With the cache drained, a count of `1` required another query and returned the same error. The managed result methods mirrored all three Go shapes using null for a nil slice and `EndOfStreamException` for `io.EOF`. [Pinned `File.Readdir` and `File.Readdirnames`](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1267-L1325) · [Pinned rooted `ReadDir`](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client_fs.go#L102-L116)

The probe exercises `File.Readdir`, `File.Readdirnames`, and `fs.ReadDirFile.ReadDir` through `DirFS.Open` against an authenticated loopback share. All three returned cached entries after explicit close or cancellation of the opening share context. A read requiring another page returned `*os.PathError` with operation `readdir` and path `entries`. After close, the Go client queried with a zero file ID and the host responded with `STATUS_INVALID_HANDLE`. After cancellation, the cause was `*smb2.ContextError` with `context.Canceled`. In both cases the two buffered entries were still available after the failed reads. With EOF already known, positive counts returned `io.EOF` and nonpositive counts returned an empty result, including for an empty directory. [Go probe](Reference/probe-go-directory-buffer.go) · [Pinned iteration](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1267-L1325)

To repeat, start a managed host from the repository root with fixture credentials and four files that fit in one directory response.

```sh
fixture=$(mktemp -d)
mkdir "$fixture/entries" "$fixture/empty"
touch "$fixture/entries/"{a,b,c,d}.txt
SMB_PASSWORD=loopback-password dotnet run -c Release --project src/Smb.Host -- \
    localdisk --addr 127.0.0.1:1445 --dir "$fixture" --user dirprobe
```

With `port_root` set to the absolute path of this repository, run the probe from the go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c` using Go 1.22 or later.

```sh
GOWORK=off go run "$port_root/tests/Smb.Client.Tests/Reference/probe-go-directory-buffer.go" 127.0.0.1:1445
```

On the same authenticated managed disk host, the managed client matched the pinned Go client through both `Share.OpenAsync` and `DirFS(...).OpenAsync(".")`. Reads of three or all entries after close reported `readdir`, path `entries`, and `STATUS_INVALID_HANDLE` from the server. The two buffered entries remained readable, and reads after known EOF produced the same outcomes for populated and empty directories. The scripted tests check the zero file ID on the page request, local completion for cached reads and known EOF, per-call cancellation, and reads queued during Stream disposal. [Managed directory tests](DirectoryBufferTests.cs)

## Pinned Go context deadlines

Run this oracle from a disposable go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. It runs the synthetic SMB peer over loopback TCP. [Go deadline oracle](Reference/context-deadline_test.go)

```sh
mkdir -p cmd/context-deadline-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-close_test.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/context-deadline_test.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/mkdir-close_test.go" cmd/context-deadline-oracle/
go test ./cmd/context-deadline-oracle -run '^Test(ContextDeadline|AppendShareCancellation|MkdirAllRecheckCancellation|MkdirAllExistingFile|MkdirCloseCancellation|MetadataCloseContext|PathOperationCancellation|WholeFileCloseContext|WholeFileCanceledIO)$' -v -count=1 -timeout=20s
```

The metadata fixture withholds the final CLOSE reply after successful stat, lstat, truncate, and timestamp requests. Canceling the opening share ends the call in both clients, with the normalized path and operation preserved. Lstat reports the closing error as `stat`. The peer then sends the late reply and the original share remains usable. A separate managed check cancels only the call token during CLOSE and confirms that stat completes when the reply arrives. [Managed fixture](MetadataCloseContextTests.cs)

The same metadata comparison cancels pending CLOSE after a successful symbolic-link request, a refused symbolic-link request with delete cleanup, and a refused truncate. Both clients report the original operation and path. A prior server refusal keeps precedence. The directory comparison verifies that canceling during a glob’s final CLOSE returns the sorted paths collected before EOF.

The path-operation fixture cancels the share while rename SET_INFO or a readlink or symlink IOCTL has no reply. Both clients return the original cancellation with normalized paths. The next request comes from the active share, so the peer observes neither CLOSE nor a delete disposition for the canceled view. The managed fixture also cancels only the call token during each operation and verifies CLOSE, plus delete disposition for the pending symlink. [Managed path-operation checks](PathOperationTests.cs)

The whole-file fixture cancels the share after the peer receives CLOSE. Both clients return collected bytes after EOF, report a `close` path error after a successful write, and preserve an earlier read or write error. A failed read still returns the completed prefix. The managed cases also cancel the per-call token during CLOSE after successful I/O. [Go fixture](Reference/context-deadline_test.go) · [Managed fixture](WholeFileCloseContextTests.cs)

Canceling the share while a second READ or a retried WRITE is pending returns the original path error before the peer replies. Both clients preserve the completed read prefix. The Go probe receives TREE_DISCONNECT as the next request, and the managed peer checks that per-call cancellation on a live share still sends CLOSE.

The path cancellation fixture also holds a metadata request for truncate, timestamp update, permission lookup, or filesystem capacity. Go and .NET return the original operation and normalized path on share cancellation. The next Go request on the live share is TREE_DISCONNECT. The managed tests check the original token and observe CLOSE when only the per-call token is canceled. [Go fixture](Reference/context-deadline_test.go) · [Managed fixture](PathOperationTests.cs)

The directory case returns a missing-file status from the first stat and a name collision from mkdir. When the share is canceled during the follow-up Lstat, both clients report the original mkdir collision. An explicitly canceled .NET per-call token still reports cancellation from the interrupted stat.

When the peer withholds its CLOSE reply, canceling the share also ends the wait. Both clients report `mkdir` cancellation at the normalized path for a single directory and at the first ancestor when the initial stat of a nested directory was closing. If the CLOSE belongs to the Lstat after a mkdir collision, both clients return that original collision. [Go close fixture](Reference/mkdir-close_test.go) · [Managed close fixture](MkdirCloseTests.cs)

When the stat succeeds and identifies a regular file, both clients report a local `mkdir` error at the normalized path of that file. The cases cover an existing leaf and an existing file where a parent directory is required. Both stop after closing the stat handle. Go returns `syscall.ENOTDIR`. On Unix, the managed inner `IOException` has `HResult` 20 and the message `not a directory`. On Windows, Go maps that errno to `ERROR_PATH_NOT_FOUND`, and the managed inner cause is `DirectoryNotFoundException`.

The Go cases cover deadline expiry and manual cancellation before and during negotiation and a file READ. `errors.Is(contextError.Err, context.DeadlineExceeded)` and `contextError.Timeout()` agree in each case. The managed loopback cases expect the corresponding `SmbContextException.IsTimeout` result and verify the late READ cannot change the caller's buffer. Explicit close reports the share context error, and managed disposal still closes the handle. The offline runner also verifies cancellation ordering, timer disposal, a 60-day deadline and sub-millisecond rounding with a controlled `TimeProvider`. [Managed deadline tests](DeadlineTests.cs)

## Pinned Go filesystem capacity

The pinned `Share.Statfs` and `File.Statfs` and their managed counterparts read the same five values from two 32-byte replies. The ordinary fixture reports 450 free allocation units on the volume and 300 available to the caller. The second fixture sets the high bit of each of the three allocation-unit counts and verifies their full unsigned values. The managed fixture reads both results through `ISmbFileSystemInfo`. [Pinned Go implementation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1414-L1485) · [Shared fixture bytes and values](Reference/file-system-info.tsv) · [Managed checks](FileSystemInfoTests.cs)

Run the Go oracle from a disposable copy of go-smb2 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, with `port_root` set to the managed repository's absolute path.

```bash
mkdir -p cmd/file-system-info-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/"{generate-read-file.go,file-close_test.go,file-system-info_test.go,file-system-info.tsv} cmd/file-system-info-oracle/
GOWORK=off go test ./cmd/file-system-info-oracle -run '^TestFileSystemInfo$' -v -count=1 -timeout=20s
```

From the managed repository root, run `dotnet run --project tests/Smb.Client.Tests -c Release` for the managed loopback case and `python3 tests/packaging/verify.py` for the separately compiled package consumer.

## Pinned Go symlink target encoding

`Share.Symlink` and `CreateSymbolicLinkAsync` send CREATE, `FSCTL_SET_REPARSE_POINT` and CLOSE for each target in the shared fixture. The scripted peers check the CREATE path and options, the handle in IOCTL and CLOSE, and the substitute name, print name and flags in the symbolic link reparse record. The peers handle the entire exchange in memory. [Pinned Go implementation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L538-L610) · [Shared fixture](Reference/symlink-targets.tsv) · [Managed checks](SymbolicLinkTests.cs)

The pinned Go implementation checks UTF-8 byte index 1 for the colon. Both clients write `é:notes`, `é:`, `漢:\notes`, `😀:notes` and `😀:` with matching substitute and print names and flag `1`. `C:notes` and `1:notes` get a `\??\` substitute prefix and flag `1`, while `C:\notes` gets the prefix and flag `0`. The root-relative `\notes` has flag `0` and uses the target in both names. For `C:`, Go returns `os.ErrInvalid` and .NET throws `ArgumentException` for `target`. The next request is TREE_DISCONNECT in both fixtures.

A live cross-client check at `7a3b6c2` used Samba 4.22.10 with mandatory signing and SMB 3.0.2. Pinned Go created nine links on an empty share and read their targets back. The managed client opened the same links, read their targets, and deleted them. The check then reversed the clients. Both directions returned the original target text for all five Unicode cases above and the four controls `notes`, `C:notes`, `C:\notes`, and `1:notes`. The share was empty after each pass.

Run the Go oracle from a disposable copy of go-smb2 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, with `port_root` set to the managed repository's absolute path. The managed check runs with `dotnet run --project tests/Smb.Client.Tests -c Release`. [Go oracle](Reference/symlink-targets_test.go)

```bash
mkdir -p cmd/symlink-targets-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/"{generate-read-file.go,file-close_test.go,symlink-targets_test.go,symlink-targets.tsv} cmd/symlink-targets-oracle/
GOWORK=off go test ./cmd/symlink-targets-oracle -run '^TestSymlinkTargets$' -v -count=1 -timeout=20s
```

## Rename, readlink, and symlink on Samba

Pinned go-smb2 and the managed standalone client agreed on 23 calls over signed SMB 3.0.2 with Samba 4.22.10. The loopback host exported two identically seeded synthetic shares with `wide links = no`. The cases covered cross-directory file and populated-directory renames, exact-name and case-only renames, collisions, missing files and parents, leading separators, readlink on a regular file, relative and dangling link targets, duplicate links, and moving a link. Each client preserved the original files on collision. Both returned `STATUS_NOT_A_REPARSE_POINT` after the link move. Samba retained the reparse data on disk and cleared the DOS reparse-point attribute in both cases. The final paths, modes, file contents, and reparse records matched.

The rename metadata regression uses an ordinary Samba 4.22.10 share over loopback with SMB 3.0 and NTLMv2. Both clients get `STATUS_SHARING_VIOLATION` when trying to rename a file or directory with its ordinary target handle open. The handle's stat stays the same after the failure. After closing that handle, rename succeeds and stat reports the old path missing. Fresh target handles and path stat preserve the case used in the lookup, while directory entries use the names stored by Samba. The regression compares size, allocation, attributes, mode and timestamps. It verifies that a parent handle opened before the rename lists both the renamed target and its replacement, with distinct metadata, after recreating the old path. [Go probe](Reference/probe-go-rename-metadata.go) · [Managed package consumer](Reference/RenameMetadata.cs.txt)

Run the comparison from the repository root with Python 3.10+, Podman, Go with the 1.22.2 toolchain, and the .NET 10 SDK. The runner starts the disposable Samba share, verifies the pinned Go source, builds the managed package consumer and checks both clients leave the share empty.

```sh
python3 tests/Smb.Client.Tests/Reference/run-rename-metadata.py
```

## Pinned Go symlink resolution and path errors

Go `82da9ad` and the managed client at `6ddfd48` agreed on 23 public results against the same scripted SMB 2.1 peer. It checks the alias and resolved CREATE paths on the mounted tree for `alias.lnk` → `target.txt`, `raccourci-é\漢😀.txt` → `données\漢😀.txt`, and `missing.lnk` → `absent.txt`. The Unicode link points to an in-share directory. The reply measures `\漢😀.txt` in UTF-16 bytes, including the surrogate pair for `😀`. Both clients send the full suffix on the retry. [Go peer and comparison](Reference/symlink-path-errors_test.go) · [Managed public API probe](Reference/SymlinkPathErrors.cs.txt) · [Symbolic Link Error Response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/f15ae37d-a787-4bf2-9940-025a8c9c0022)

| Public operation | Result in both clients |
| --- | --- |
| Share stat | Returns the resolved basename and size 7. A denied CLOSE reports `stat` on the input alias. |
| Share truncate | Sends size 5 in `FILE_END_OF_FILE_INFORMATION` for the resolved handle. A denied SET_INFO or CLOSE reports `truncate` on the input alias. |
| Handle stat and close | The handle name is the full resolved path. Stat returns the resolved basename and size 5. Denied QUERY_INFO and CLOSE report `stat` and `close` on the resolved path. Close can be retried on the same handle. |
| Missing target | The resolved CREATE returns `STATUS_OBJECT_NAME_NOT_FOUND`. Share stat, truncate and open report their respective operations on `missing.lnk`. |

The peer returns `STATUS_ACCESS_DENIED` for the ordinary operation errors. Go exposes `os.ErrPermission` and `os.ErrNotExist` inside `os.PathError`. Managed code exposes `UnauthorizedAccessException` and `FileNotFoundException` inside `SmbPathException`, each carrying the original status in an inner `SmbResponseException`. [CLOSE status codes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/f2b4183a-29c2-4fc0-a5de-fe290408f68c) · [QUERY_INFO status codes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/abb48417-27e5-4a16-82e0-3e5981db97e8) · [SET_INFO status codes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/194c56d2-7fdc-4640-a2be-8bea6f8d177a)

Run from the managed repository root with `go_checkout` set to an absolute path to a disposable Go checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`.

```bash
port_root=$(pwd)
scratch=$(mktemp -d)
reference="$port_root/tests/Smb.Client.Tests/Reference"
dotnet new console --framework net10.0 --no-restore --output "$scratch/consumer" --name Probe
cp "$reference/SymlinkPathErrors.cs.txt" "$scratch/consumer/Program.cs"
dotnet add "$scratch/consumer/Probe.csproj" reference "$port_root/src/Smb.Client/Smb.Client.csproj"
dotnet build "$scratch/consumer/Probe.csproj" -c Release
(
    cd "$go_checkout" || exit 1
    mkdir -p cmd/symlink-path-errors
    cp "$reference/"{generate-read-file.go,file-close_test.go,symlink-path-errors_test.go} cmd/symlink-path-errors/
    GOWORK=off SMB_SYMLINK_PATH_CONSUMER="$scratch/consumer/bin/Release/net10.0/Probe.dll" \
        go test ./cmd/symlink-path-errors -run '^TestSymlinkPathErrors$' -v -count=1 -timeout=30s
)
```

## Pinned Go open flags

The scripted SMB 2.1 peer compares the complete CREATE request body and public open result from both clients for 128 combinations of access and creation flags, each with permissions `0466` and `0200`. This includes the combined write-only and read-write bits, exclusive with and without create, truncate, append, and sync. For append, the peer returns a length above 4 GiB that differs from the size in CREATE and checks that the client queries FILE_STANDARD_INFORMATION on the new handle. Two additional cases return a denied or short length reply. Both clients return the handle at offset zero in those cases. Three failed CREATE replies check the normalized path and error cause for a missing name, a name collision, and access denial. The peer expects the next open or tree disconnect immediately after each failed CREATE. [Go fixture](Reference/open-flags_test.go) · [Managed consumer](Reference/OpenFlags.cs.txt)

The same comparison covers all six `FileMode` values with all three `FileAccess` values and both permission masks. It also calls `CreateAsync` and `OpenAsync` alongside Go’s `Share.Create` and `Share.Open`, including their default attributes. All 299 cases matched in two race-enabled runs using a fresh Release NuGet consumer on Linux x64.

From the repository root, set `go_checkout` to a disposable go-smb2 v1.1.0 checkout and run the following commands with Bash.

```bash
scratch=$(mktemp -d)
reference="$PWD/tests/Smb.Client.Tests/Reference"
dotnet new console -n Probe -o "$scratch/consumer" --framework net10.0 --no-restore
cp "$reference/OpenFlags.cs.txt" "$scratch/consumer/Program.cs"
dotnet add "$scratch/consumer/Probe.csproj" reference "$PWD/src/Smb.Client/Smb.Client.csproj"
dotnet build "$scratch/consumer/Probe.csproj" -c Release
(
    cd "$go_checkout" || exit 1
    mkdir -p cmd/open-flags
    cp "$reference/"{generate-read-file.go,file-close_test.go,open-flags_test.go} cmd/open-flags/
    GOWORK=off SMB_OPEN_FLAGS_CONSUMER="$scratch/consumer/bin/Release/net10.0/Probe.dll" \
        go test ./cmd/open-flags -run '^TestOpenFlags$' -v -count=1 -timeout=45s
)
```

## Pinned Go file modes

The pinned Go client and an independent NuGet consumer read identical CREATE, QUERY_DIRECTORY, and FILE_ALL_INFORMATION metadata from a scripted SMB 2.1 peer. The comparison checks path stat, lstat, directory entries and open-handle stat against Go's `FileStat.Mode()`. It compares the unsigned value and its four little-endian bytes, along with the raw attributes, Unix permissions, and directory and symlink flags. The 64 observations cover all eight combinations of read-only, directory, and reparse-point attributes, both alone and with all other attribute bits set. The probes also compare the SHA-256 of the mode bytes for all 262,144 attribute masks through `0x3ffff`, covering every bit defined by either client. [Go fixture](Reference/file-modes_test.go) · [NuGet consumer](Reference/FileModes.cs.txt) · [Public mapping](../../src/Smb.Client/README.md#file-modes)

On the first open handle, both clients query file information, truncate to 2,049 bytes and query again using the same file ID. The peer reports 31 bytes and 512 allocated before the truncate, then 2,049 bytes and 4,096 allocated. The second stat reflects the new values and the first stat retains its original values.

In go-smb2 v1.1.0, `ReadDir` wraps each `*FileStat` in a directory entry. `Name`, `IsDir`, and `Type` read the stored metadata, `Info` returns it on every call, and `Sys` returns the same pointer. The managed adapter returns the `SmbFileStat` directly, with `Name`, `IsDirectory`, and `GoFileType` exposing the corresponding values. [Pinned directory adapter](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client_fs.go#L78-L120) · [Pinned directory decoder](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1967-L1987) · [Pinned FileStat](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L2072-L2121)

On a private loopback peer, both clients returned the same 16 entries in a one-entry read followed by a read of the remainder. After closing the handle, Go edits the metadata through `Info().Sys()` and C# uses `UpdateFrom`. Repeated access sees the edited name, type bits, directory flag, sizes, four signed Unix nanosecond values, and modification-time offset. Each sibling retains its own values, and a fresh sorted listing returns independent metadata with the original values. The peer expects the listing's CREATE immediately after CLOSE. A C# record copied with `with` retains its own values. The comparison passed with Go 1.22.2's race detector and a fresh NuGet consumer built with .NET SDK 10.0.114 on Linux x64.

Set `go_checkout` to a disposable go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. From this repository root, run the comparison with Go and the .NET 10 SDK.

```bash
scratch=$(mktemp -d)
reference="$PWD/tests/Smb.Client.Tests/Reference"
for package in Kerberos Smb.Authentication Smb.Cryptography Smb.Transport Smb.Wire Smb.Client; do
    dotnet pack "src/$package" -c Release -o "$scratch/feed" \
        -p:PackageVersion=1.0.0-file-modes -p:RestoreLockedMode=true || exit 1
done
mkdir "$scratch/consumer"
cp "$reference/FileModes.cs.txt" "$scratch/consumer/Program.cs"
cat > "$scratch/consumer/Probe.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Smb.Client" Version="1.0.0-file-modes" />
  </ItemGroup>
</Project>
EOF
dotnet restore "$scratch/consumer/Probe.csproj" --source "$scratch/feed" --packages "$scratch/nuget-cache"
dotnet build "$scratch/consumer/Probe.csproj" -c Release --no-restore
(
    cd "$go_checkout" || exit 1
    mkdir -p cmd/file-modes
    cp "$reference/"{generate-read-file.go,file-close_test.go,file-modes_test.go} cmd/file-modes/
    GOWORK=off SMB_FILE_MODE_CONSUMER="$scratch/consumer/bin/Release/net10.0/Probe.dll" \
        go test ./cmd/file-modes -run '^TestFileModes$' -v -count=1 -timeout=30s
)
```

## Pinned Go file timestamp vectors

`Reference/file-times.tsv` records the pinned client's FILETIME decoding and the FILE_BASIC_INFORMATION payload produced by the conversions used in `Share.Chtimes`. The managed loopback tests exercise path stat and lstat, open-handle stat, DirFS stat and directory enumeration, and both timestamp setters. On Linux and macOS they also compare the local offsets from the Go vectors using the named zones. The New York vector covers 4 ns before and exactly at the April 1969 spring-forward and November 2024 fall-back transitions. The pre-epoch value truncates to the transition tick, but carries the earlier offset. The Kolkata vector includes signed sub-tick values around the Unix epoch. The tests also verify that constructing or copying a record preserves supplied offsets and that copies preserve sub-tick nanoseconds on untouched properties. The same fixture initializes all four public Unix nanosecond properties and replaces individual values on a copy. At `804d051`, an independent .NET consumer and pinned go-smb2 `FileStat` assignments agreed on all four nanosecond values for nine instants in each of UTC, Asia/Kolkata and America/New_York. The inputs included both signed limits, ±1 ns and the New York transition instants. At the minimum signed value, the Go and .NET local offsets differed by 28 seconds in Kolkata and 58 seconds in New York. Both clients retained the exact instant.

On 64-bit glibc Linux, the loopback suite also launches clients with named time zones to compare the new exact offset properties against the pinned Go vectors. The tests cover New York DST transitions and the 1905 Kolkata transition from `+05:21:10` to `+05:30`, including wrapped FILETIMEs that decode to 4 ns before the transition. Manila covers the 1844 date-line change and the signed nanosecond limits. Its earlier offset of `−15:56:08` fits in `TimeSpan` and exceeds the `DateTimeOffset` range. The tests also check that a managed-only change to `TZ` and a stale `TimeZoneInfo.Local` do not attach the wrong zone's offset.

Regenerate the vectors from the same checkout.

```sh
mkdir -p cmd/file-time-vectors
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-file-times.go" cmd/file-time-vectors/main.go
GOTOOLCHAIN=go1.22.2 GOWORK=off go run -mod=readonly ./cmd/file-time-vectors > "$port_root/tests/Smb.Client.Tests/Reference/file-times.tsv"
```

The public Go `Share.Chtimes` fixture checks the 40-byte SET_INFO payload and request fields against all 11 write vectors. The managed suite checks both timestamp setters against the same bytes. Cases include both timestamps set to Go's zero time, either timestamp zero while the other is one tick from the Unix epoch, and adjacent instants on both sides of an exact 100 ns tick. All eleven wire payloads matched. For DateTimeOffset inputs, the managed test uses the equivalent 100 ns tick. [Go public API fixture](Reference/chtimes_test.go) · [Managed public API fixture](FileTimeTests.cs)

Run the public API comparison and the managed checks from the disposable pinned Go checkout.

```sh
mkdir -p cmd/chtimes
cp "$port_root/tests/Smb.Client.Tests/Reference/"{generate-read-file.go,file-close_test.go,chtimes_test.go,file-times.tsv} cmd/chtimes/
GOTOOLCHAIN=go1.22.2 GOWORK=off go test -mod=readonly -count=1 -v ./cmd/chtimes -run '^TestChtimesWire$'
dotnet run --project "$port_root/tests/Smb.Client.Tests" -c Release
```

### Local file timestamps on Samba

The public API probes read two files seeded on the Samba 4.19.5-Ubuntu filesystem. With Go 1.22.2 and .NET SDK 10.0.114 on Linux, all four timestamps and the modification-time alias agreed on Unix nanoseconds before the fix. The managed offsets were zero. After the fix, Share stat, DirFS stat, and open-handle stat agreed on nanoseconds, local clock readings and offsets in all three zones.

| Client zone | Winter write time | Summer write time |
| --- | --- | --- |
| `Etc/UTC` | `2024-01-02 03:04:05.123456700 +00:00` | `2024-07-02 03:04:05.765432100 +00:00` |
| `Asia/Kolkata` | `2024-01-02 08:34:05.123456700 +05:30` | `2024-07-02 08:34:05.765432100 +05:30` |
| `America/New_York` | `2024-01-01 22:04:05.123456700 -05:00` | `2024-07-01 23:04:05.765432100 -04:00` |

Use a disposable Samba share named `share` on loopback with the synthetic account `WORKGROUP\alice` and password `secret`. On the server filesystem, seed its root at `share_root` with these files.

```sh
mkdir -p "$share_root/fixtures"
touch -d '2024-01-02 03:04:05.123456700 UTC' "$share_root/fixtures/winter.txt"
touch -d '2024-07-02 03:04:05.765432100 UTC' "$share_root/fixtures/summer.txt"
touch -d '1905-01-02 03:04:05.123456700 UTC' "$share_root/fixtures/historical.txt"
touch -d '1905-12-31 18:38:49.999999900 UTC' "$share_root/fixtures/transition-before.txt"
touch -d '1905-12-31 18:38:50 UTC' "$share_root/fixtures/transition-at.txt"
```

Set `port` to the Samba loopback port, `go_checkout` to the pinned checkout, and `port_root` to the managed repository's absolute path. Build and compare the probes.

```sh
probe=$(mktemp -d)
reference="$port_root/tests/Smb.Client.Tests/Reference"
(cd "$go_checkout" && GOWORK=off go build -o "$probe/go-stat" "$reference/probe-go-file-times.go")
cp "$reference/FileTimes.cs.txt" "$probe/Program.cs"
cat > "$probe/Probe.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="$port_root/src/Smb.Client/Smb.Client.csproj" />
  </ItemGroup>
</Project>
EOF
dotnet build -c Release "$probe/Probe.csproj"
for zone in Etc/UTC Asia/Kolkata America/New_York; do
    TZ="$zone" "$probe/go-stat" "$port" winter.txt summer.txt > "$probe/go.tsv"
    TZ="$zone" dotnet "$probe/bin/Release/net10.0/Probe.dll" "$port" winter.txt summer.txt > "$probe/managed.tsv"
    diff -u "$probe/go.tsv" "$probe/managed.tsv" || exit 1
done
```

With `TZ=Asia/Kolkata`, all three stat operations reported `-2051124954876543300` Unix nanoseconds for the write time of `historical.txt`. Pinned Go reported `08:25:15.123456700` at offset `19270` seconds. The managed `DateTimeOffset` reported `08:26:05.123456700` at offset `19320` seconds. Passing `--exact-offsets` to the .NET probe matched all of Go's columns for the historical file, the two files bracketing the transition, and the summer file. This check passed in `Asia/Kolkata`, `America/New_York` and `Etc/UTC` with Go 1.22.2, .NET 10.0.14, glibc 2.39, and Linux tzdata 2026e.

```sh
for zone in Etc/UTC Asia/Kolkata America/New_York; do
    TZ="$zone" "$probe/go-stat" "$port" historical.txt transition-before.txt transition-at.txt summer.txt > "$probe/go.tsv"
    TZ="$zone" dotnet "$probe/bin/Release/net10.0/Probe.dll" --exact-offsets "$port" \
        historical.txt transition-before.txt transition-at.txt summer.txt > "$probe/managed.tsv"
    diff -u "$probe/go.tsv" "$probe/managed.tsv" || exit 1
done
```

Each timestamp column contains signed Unix nanoseconds, the local clock reading and the offset in seconds. [Go probe](Reference/probe-go-file-times.go) · [.NET probe](Reference/FileTimes.cs.txt) · [Client timestamp representation](../../src/Smb.Client/README.md#file-timestamps)

### Default Linux time zones

Fresh processes using Go 1.22.2 and .NET 10.0.14 read the same nine files through share stat, DirFS stat, and open-handle stat on Samba 4.19.5-Ubuntu. All 675 timestamp observations matched for signed Unix nanoseconds, local clock readings reconstructed from exact offsets, and offset seconds. Each observation set included all four timestamp fields and the modification-time alias. The control at `b2b1f86` returned null for the exact offsets in all five configurations. Its managed `DateTimeOffset` output matched the candidate byte for byte.

| Process configuration | Matched timestamp fields | Example offsets in seconds |
| --- | ---: | --- |
| Unset `TZ`, Kolkata symlink at `/etc/localtime` | 135 | `19270` just before the 1905 transition, `19800` at it |
| Unset `TZ`, Kolkata data as a regular file at `/etc/localtime` | 135 | `19270`, `19800` at the same instants |
| Unset `TZ`, New York symlink at `/etc/localtime` | 135 | `-18000`, `-14400` at the 1969 spring transition and the reverse at the 2024 fall transition |
| Empty `TZ`, Kolkata system zone | 135 | `0` throughout |
| Empty `TZ`, Kolkata system zone and a custom `TZDIR/Universal` containing Kolkata data | 135 | `0` throughout |

Run the probes above under Bubblewrap to give each process a private `/etc/localtime`. Retain the five files above and add files at `1969-04-27 06:59:59.999999900 UTC`, `1969-04-27 07:00:00 UTC`, `2024-11-03 05:59:59.999999900 UTC`, and `2024-11-03 06:00:00 UTC` with `touch -d` to reproduce the New York boundaries. Pass the same names to both probes. The Go probe must be built with `GOTOOLCHAIN=go1.22.2`.

~~~bash
box=(bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /etc)
zone=(--symlink /usr/share/zoneinfo/Asia/Kolkata /etc/localtime)
settings=(--unsetenv TZ --unsetenv TZDIR)
files=(historical.txt transition-before.txt transition-at.txt winter.txt summer.txt)
"${box[@]}" "${zone[@]}" "${settings[@]}" "$probe/go-stat" "$port" "${files[@]}" > "$probe/go.tsv"
"${box[@]}" "${zone[@]}" "${settings[@]}" dotnet "$probe/bin/Release/net10.0/Probe.dll" \
    --exact-offsets "$port" "${files[@]}" > "$probe/managed.tsv"
diff -u "$probe/go.tsv" "$probe/managed.tsv"
~~~

Repeat with `--ro-bind` in place of `--symlink` for the regular file, and with `America/New_York` in place of `Asia/Kolkata` for the New York case. Repeat the Kolkata symlink case with `--setenv TZ ''` in place of `--unsetenv TZ` for UTC. To test the shadowed file, link `Universal` to the Kolkata TZif in a temporary directory and use `--setenv TZDIR` with that directory's absolute path.

The managed loopback checks also passed with Kolkata, New York, and Manila symlinks, the regular Kolkata file, and empty `TZ`. They exercise directory entries, managed-only `TZ` changes, stale managed zones after restoring `TZ`, and wrapped FILETIMEs 4 ns before the Kolkata and New York transitions. With `TZ` unset, both a missing `/etc/localtime` and a synthetic TZif with no matching installed zone retained null exact offsets in the metadata decoder. [Decode latency, allocations, and reproduction](../performance/client-metadata-system-zone.md)

## Large directory enumeration

Run `python3 tests/Smb.Client.Tests/Reference/run-client-example.py --directory-pages` on Linux with Podman. The runner builds the pinned Go client and server from their verified module archives, packs the standalone .NET client, and seeds three disposable shares with 3,100 files in reverse name order. Both clients use SMB 3.0.2. Each performs a sorted whole-directory read, then opens the directory again and asks for 113 entries at a time through EOF. The runner checks every name and size against the disk fixture, compares the order seen by the clients, and counts wire requests and end-of-directory replies.

| Server | Entries returned by each client, per listing | Successful QUERY_DIRECTORY replies per listing | Final status |
| --- | ---: | ---: | --- |
| Pinned Go `d07dc723` | 163 | 1 | `STATUS_NO_MORE_FILES` |
| Managed `f2ff3c5` | 163 | 1 | `STATUS_NO_MORE_FILES` |
| Managed with paging fix | 3,100 | 20 | `STATUS_NO_MORE_FILES` |
| Samba 4.22.10, signing required | 3,100 | 2 | `STATUS_NO_MORE_FILES` |

The 65,536-byte transaction buffer holds 163 of the fixture's 400-byte directory records. Pinned Go and managed `f2ff3c5` ended the scan there, leaving 2,937 on-disk names absent from both clients' results. With the managed paging fix, both clients received every name and size in both the whole-directory and 113-entry reads. Each client sent 42 directory queries across the two listings, including their two end-of-directory replies. [Server pagination fixture](../Smb.Server.Tests/Reference/README.md#directory-pages-and-compound-query-offsets)

For the page-error comparison, copy `Reference/generate-read-file.go` and `Reference/directory-page-error_test.go` into `cmd/pages` in the pinned go-smb2 module and run `go test ./cmd/pages`. The scripted peer returns `b` and `a`, then rejects the following query with `STATUS_ACCESS_DENIED`. The original read of three names returns a nil slice and a `readdir` path error for `listing` with `os.ErrPermission`. A read of one entry retrieves `b`. A retry for two names on the same handle returns `a` followed by `c` from the next successful page. The managed fixture checks the same cache behavior and confirms that both result methods preserve the path error and access-denied status. It also verifies that per-call cancellation throws while waiting for a query or for concurrent disposal, and that disposal ends iteration. [Go oracle](Reference/directory-page-error_test.go) · [Managed regression](DirectoryBufferTests.cs)

For an ordinary read of three entries, the peer returns a first page of two names and withholds the next credit until explicit CLOSE returns. After successful CLOSE, the pinned Go client sends a zero file ID. The managed client originally sent the open ID because it captured the ID before waiting for the credit. With the fix, both return nil entries and a `readdir` path error for `entries` when the peer replies `STATUS_INVALID_HANDLE`. Two one-entry reads then return the cached names in order, and a further read needs another zero-ID query. After a denied CLOSE, both keep the open ID, return the first three names across two pages, and leave the fourth name buffered. Once the peer reports end of directory, that state remains available after a successful close retry. [Go oracle](Reference/directory-page-error_test.go) · [Managed regression](DirectoryBufferTests.cs)

For a whole-directory read, the peer returns a successful page containing only `.` and `..`, two pages of ordinary names, and EOF, then withholds the CLOSE reply. Both clients continue past the first page, retain `.hidden`, and sort U+E000 before U+10000 across pages. The peer encodes names as UTF-16LE surrogate pairs where needed. Canceling the opening share context while CLOSE is pending returns the sorted listing in Go and C#. Canceling only the managed per-call token lets CLOSE finish. The managed call still returns the listing when the peer rejects that CLOSE. [Go oracle](Reference/directory-page-error_test.go) · [Managed regression](DirectoryBufferTests.cs)

The rooted adapter also matched Go's `io/fs.ReadDir` over `share.DirFS("listing")`. Go opens the directory, reads all entries through the handle and sorts by name. The managed adapter delegates the rooted path to the share's sorted listing. The paired regression checks both entry points when the second page returns `STATUS_ACCESS_DENIED` and CLOSE returns `STATUS_INVALID_HANDLE`. Both report the query's `readdir` error with the resolved share path and discard the first page. [Go fixture](Reference/directory-page-error_test.go) · [Managed fixture](DirectoryBufferTests.cs)

With QUERY_DIRECTORY pending, canceling the opening share returns a `readdir` error for the directory before the peer replies. The Go fixture verifies that the next request comes from a stat on the live share. The managed fixture checks both the canceled share and the per-call token, including the original token identity and the CLOSE sent for the latter. [Go fixture](Reference/directory-page-error_test.go) · [Managed fixture](ResponseBufferTests.cs)
