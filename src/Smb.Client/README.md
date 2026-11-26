# Smb.Client

Smb.Client is a .NET 10 library for SMB 2.0.2, 2.1, 3.0, 3.0.2, and 3.1.1 over Direct TCP. It depends on the repository's SMB transport, wire, authentication, and cryptography libraries. A connection carries one authenticated session and any number of mounted shares.

```csharp
using Smb.Authentication;
using Smb.Client;

using var initiator = new NtlmInitiator(user: "alice", password: password, domain: "WORKGROUP");
var dialer = new Dialer { Initiator = initiator };

await using var session = await dialer.ConnectAsync("files.example.com", cancellationToken: cancellationToken);
await using var share = await session.MountAsync("documents", cancellationToken);
byte[] report = await share.ReadFileAsync(@"quarterly\report.txt", cancellationToken);
await share.UnmountAsync(cancellationToken);
await session.LogoffAsync(cancellationToken);
```

Use `Dialer.DialAsync` to start from an already-connected socket or a duplex stream. `SmbFile` implements `Stream`. `ReadAtAsync` and `WriteAtAsync` use independent positions and can run concurrently. Dispose files before unmounting their share. `DisposeAsync` on the session closes its transport. Use `LogoffAsync` to send the protocol logoff.

`SmbShare.UnmountAsync` sends TREE_DISCONNECT for the same tree on each explicit call, including through views created by `WithContext` or `WithDeadline`. It honors the view's context and the per-call cancellation token. The peer's reply determines the result. A peer that has already removed the tree can return `STATUS_NETWORK_NAME_DELETED`, which surfaces as `SmbResponseException`. If cancellation ends the wait for a sent request, the peer may still disconnect the tree before a retry.

After a successful `UnmountAsync`, file and directory requests through the share, its context views, and existing `SmbFile` handles still use the original tree ID. Local argument checks and cancellation still apply. For requests sent to the peer, its reply determines the result. A server that removed the tree typically returns `STATUS_NETWORK_NAME_DELETED`, which path-based operations expose as the cause of an `SmbPathException`.

`SmbShare.DisposeAsync` uses a separate cleanup context. Once an explicit unmount or disposal receives a valid success reply, subsequent disposal calls on the share or its views complete without sending another TREE_DISCONNECT. After disposal completes, ordinary SMB requests through those views and existing handles fail locally.

## Cancellation and deadlines

Use `WithContext(CancellationToken)` to attach cancellation to a session or share view. A view can also take a per-call token. Plain tokens report ordinary cancellation because .NET uses the same signal for `Cancel` and `CancelAfter`.

Use `SmbDeadline` to distinguish expiry from cancellation. It takes an absolute `DateTimeOffset` and can also observe a cancellation token. The optional `TimeProvider` controls the clock and timer. The context measures the remaining time from creation using elapsed time, so subsequent wall-clock adjustments do not move the deadline. Dispose it after all operations using it have completed.

```csharp
using var deadline = new SmbDeadline(DateTimeOffset.UtcNow.AddSeconds(10), cancellationToken);
await using var session = await dialer.ConnectWithDeadlineAsync("files.example.com", deadline);
await using var share = await session.WithDeadline(deadline).MountAsync("documents");
byte[] report = await share.WithDeadline(deadline).ReadFileAsync(@"quarterly\report.txt");
```

`DialWithDeadlineAsync` accepts an already-connected socket or a duplex stream. A dial's context applies through negotiation and authentication. The returned session starts with a fresh context, as does a share returned by `MountAsync`. `WithDeadline` and `WithContext` replace the view's context. `DirFS` and files opened through a share view use that view's context, including for an explicit `SmbFile.CloseAsync`.

`SmbContextException` reports `context canceled` or `context deadline exceeded`. `IsTimeout` is true when the deadline signal wins. For requests that use both a view's context and a per-call token, the first signal delivered determines the cause. If both signals are already set, those requests use the view's cause. File and path operations can wrap the context exception in `SmbPathException` or `SmbLinkException`.

An expired deadline can prevent a request from being sent or end the local wait for an outstanding request. Notification depends on the timer's resolution and scheduling. Once the connection has accepted an outgoing frame, the connection finishes sending it even if the caller cancels. Later requests and cleanup use the same ordered sender. The server can still complete the canceled request. Convenience operations and disposal release handles using a separate cleanup path. Cleanup can wait for the server after a deadline expires. Local seeks and glob lookups follow the cancellation behavior described below. The managed context carries a deadline and cancellation, and has no equivalent to Go context values.

When an append open succeeds, the client queries the file length to set the initial position. If the opening share’s context is canceled during that query, `OpenFileAsync` returns the handle at position zero, matching go-smb2. Canceling the explicit per-call token during the query closes the handle and reports cancellation.

## Reference API

The pinned root `smb2` package declares 112 public symbols with Go 1.16 or later. This includes 14 named types, four aliases, 58 receiver methods, five interface methods, 25 fields, two functions, two constants, and two variables. The `go1.16` build constraint adds `Share.DirFS`, bringing the total from 111 to 112. The .NET 10 package always exposes the adapter.

| go-smb2 v1.1.0 | .NET |
| --- | --- |
| `Dialer`, `Dialer.Dial`, `Dialer.DialContext` | `Dialer.DialAsync` accepts a connected `Socket` or duplex `Stream` and an optional `CancellationToken`. Use `Dialer.DialWithDeadlineAsync` for a deadline context. `ConnectAsync` and `ConnectWithDeadlineAsync` also open the socket. |
| `Dialer.MaxCreditBalance`, `Dialer.Negotiator`, `Dialer.Initiator` | The same-named writable `Dialer` properties. A zero credit balance selects 128. Each dial or connect call captures its settings at entry. |
| `Negotiator`, `Negotiator.RequireMessageSigning`, `Negotiator.ClientGuid`, `Negotiator.SpecifiedDialect` | `Negotiator` and its same-named writable properties. Use `new Guid(bytes)` to preserve Go's 16 wire bytes. `Guid.Empty` generates fresh wire bytes for each NEGOTIATE request and stays empty in the settings. `SmbDialect.Default` corresponds to zero and offers all supported dialects. |
| `Initiator`, `NTLMInitiator` | `IAuthenticationInitiator`, `NtlmInitiator` in `Smb.Authentication`. Go's `Initiator` has package-private methods. The managed interface exposes the exchange methods for external implementations. |
| `NTLMInitiator.User`, `NTLMInitiator.Password`, `NTLMInitiator.Hash`, `NTLMInitiator.Domain`, `NTLMInitiator.Workstation`, `NTLMInitiator.TargetSPN` | `NtlmInitiator` constructor arguments `user`, `password`, `ntHash`, `domain`, `workstation`, `targetSpn`. A supplied hash takes precedence over the password in both clients. The managed constructor rejects an empty user and any non-null hash whose length differs from 16 bytes. Go checks the user when dialing and uses a non-nil hash of any length as an HMAC key. |
| `Session`, `Session.WithContext`, `Session.Mount`, `Session.ListSharenames`, `Session.Logoff` | `SmbSession` with `WithContext` or `WithDeadline`, `MountAsync`, `ListShareNamesAsync`, `LogoffAsync` |
| `Share`, `Share.WithContext`, `Share.Umount`, `Share.Create`, `Share.Open`, `Share.OpenFile` | `SmbShare` with `WithContext` or `WithDeadline`, `UnmountAsync`, `CreateAsync`, `OpenAsync`, `OpenFileAsync`. Use the `SmbOpenFlags` overload for Go-style flag combinations. |
| `Share.Mkdir`, `Share.MkdirAll`, `Share.Remove`, `Share.RemoveAll`, `Share.Rename` | `CreateDirectoryAsync`, `CreateDirectoryAllAsync`, `RemoveAsync`, `RemoveAllAsync`, `RenameAsync` |
| `Share.Readlink`, `Share.Symlink`, `Share.Lstat`, `Share.Stat`, `Share.Truncate`, `Share.Chtimes`, `Share.Chmod` | `ReadLinkAsync`, `CreateSymbolicLinkAsync`, `LstatAsync`, `StatAsync`, `TruncateAsync`, `SetTimesAsync` or `SetTimesUnixNanosecondsAsync`, `ChmodAsync` |
| `Share.ReadDir`, `Share.ReadFile`, `Share.WriteFile`, `Share.Statfs`, `Share.Glob`, `Share.DirFS` | `ReadDirectoryAsync`, `ReadFileAsync`, `WriteFileAsync`, `StatFileSystemAsync`, `GlobAsync`, `DirFS` |
| `File`, `File.Close`, `File.Name`, `File.Read`, `File.ReadAt`, `File.Write`, `File.WriteAt`, `File.WriteString` | `SmbFile` with `CloseAsync`, `Name`, `ReadWithResultAsync`, `ReadAtWithResultAsync`, `WriteWithResultAsync`, `WriteAtWithResultAsync`, and `WriteStringWithResultAsync`. Once the handle is closed, `CloseAsync` throws `SmbPathException` with operation `close`, the file name, and an inner `ObjectDisposedException`, corresponding to Go's `os.PathError` wrapping `os.ErrInvalid`. `Stream.Close`, `Dispose`, and `DisposeAsync` are idempotent. |
| `File.Readdir`, `File.Readdirnames`, `File.Seek`, `File.Stat`, `File.Statfs`, `File.Sync`, `File.Truncate`, `File.Chmod` | `ReadDirectoryAsync`, `ReadDirectoryNamesAsync`, `SeekAsync`, `StatAsync`, `StatFileSystemAsync`, `SyncAsync`, `TruncateAsync`, `ChmodAsync` |
| `File.ReadFrom`, `File.WriteTo` | `ReadFromWithResultAsync`, `WriteToWithResultAsync` return the count and error. `ReadFromAsync`, `WriteToAsync`, and `CopyToAsync` throw on failure. |
| `FileStat`, `FileStat.FileName`, `FileStat.Name`, `FileStat.EndOfFile`, `FileStat.Size`, `FileStat.AllocationSize`, `FileStat.FileAttributes` | `SmbFileStat` with `Name` for both Go name members, `EndOfFile`, `Size`, `AllocationSize`, and `FileAttributes` (the .NET enum carries the SMB attribute bits). |
| `FileStat.CreationTime`, `FileStat.LastAccessTime`, `FileStat.LastWriteTime`, `FileStat.ChangeTime`, `FileStat.ModTime` | The same-named `DateTimeOffset` properties and `ModificationTime` for `ModTime`. Each has a corresponding `UnixNanoseconds` property. See [File timestamps](#file-timestamps). |
| `FileStat.Sys`, `FileStat.Mode`, `FileStat.IsDir` | Stat calls return `SmbFileStat` directly. `Mode` contains the permission bits as `UnixFileMode`. Use `IsDirectory` and `IsSymbolicLink` for Go's directory and symlink type bits. |
| `FileFsInfo`, `FileFsInfo.BlockSize`, `FileFsInfo.FragmentSize`, `FileFsInfo.TotalBlockCount`, `FileFsInfo.FreeBlockCount`, `FileFsInfo.AvailableBlockCount` | `ISmbFileSystemInfo` with the same-named get-only `ulong` properties, which consumers can implement. `SmbShare.StatFileSystemAsync` and `SmbFile.StatFileSystemAsync` return `SmbFileSystemInfo`, which implements the interface. `BlockSize` is bytes per sector and `FragmentSize` is sectors per allocation unit. `TotalBlockCount` reports the volume's total allocation units, `FreeBlockCount` reports the actual free allocation units on the volume, and `AvailableBlockCount` reports the allocation units available to the caller. |
| `TransportError`, `TransportError.Err`, `TransportError.Error` | `SmbTransportException` retains its constructor cause in `InnerException`. Reading `Message` formats the current cause, or `connection error: <nil>` for a null cause. Path and link exceptions likewise reflect edits to their nested error text. |
| `InternalError`, `InternalError.Message`, `InternalError.Error` | `SmbInternalException`. The constructor's `message` initializes the writable `string RawMessage`. Each read of `Message` prepends `"internal error: "` to the current raw text. |
| `InvalidResponseError`, `InvalidResponseError.Message`, `InvalidResponseError.Error` | `SmbInvalidResponseException`. The constructor's `message` initializes the writable `string RawMessage`. Each read of `Message` prepends `"invalid response error: "` to the current raw text. The optional constructor cause is available through `InnerException`. |
| `ResponseError`, `ResponseError.Code`, `ResponseError.Error` | `SmbResponseException`. The constructor's `status` initializes the writable `uint Status`. Each read of `Message` prepends `"response error: "` to the description of the current status. For an unknown status, it returns just that prefix, including the trailing space. `ErrorData` exposes response data held privately by Go. |
| `ContextError`, `ContextError.Err`, `ContextError.Error`, `ContextError.Timeout` | `SmbContextException` with `InnerException`, `Message`, and `IsTimeout`. In Go, check `errors.Is(contextError.Err, context.DeadlineExceeded)` or call `contextError.Timeout()`. In .NET, use `SmbDeadline` and check `IsTimeout`. |
| `NORMALIZE_PATH`, `PathSeparator`, `IsPathSeparator`, `Match`, `ErrBadPattern` | `SmbPath.NormalizePaths`, `PathSeparator`, `IsPathSeparator`, `Match` for .NET text, `MatchBytes` for Go's arbitrary byte strings, and `SmbBadPatternException`. Normalization is enabled by default and the separator is `\`. `IsPathSeparator` takes a `char` on .NET and a `uint8` in Go. |
| Deprecated `Client`, `RemoteFileSystem`, `RemoteFile`, `RemoteFileStat`, `MaxReadSizeLimit` | `SmbSession`, `SmbShare`, `SmbFile`, `SmbFileStat`, obsolete `SmbFile.MaxReadSizeLimit` (`0x100000`). C# consumers can define a source alias with `using`. |

Reuse a `Dialer` with a fresh connection for each session. Assigning `Dialer.Negotiator` copies the supplied values, matching Go's struct assignment. Reading the property gives access to the dialer's current options, so `dialer.Negotiator.SpecifiedDialect = SmbDialect.Smb210` changes the next dial. These options are captured together with the credit balance and initiator reference when each call starts. Complete edits before starting the call that should use them. On an SMB wildcard response the client offers SMB 2.1 again, including for repeated wildcards. As in Go, the reusable dialer remembers 2.1 for the next connection. If the caller has meanwhile selected a different dialect or replaced the negotiator, the next dial uses those settings. [Pinned dial options](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L21-L73) · [Pinned negotiation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L17-L146) · [Reuse fixtures](../../tests/Smb.Client.Tests/README.md#dialer-reconfiguration)

Object initializers still compile. Rebuild assemblies that called the former `init` accessors before deploying the updated library.

`SmbPath.MatchBytes(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name)` compares literals byte for byte. The `?` wildcard and character classes consume one UTF-8 scalar from the name, treating each malformed byte as U+FFFD. An encountered malformed class, including invalid UTF-8 in the class itself, throws `SmbBadPatternException`. With `NormalizePaths` enabled, matching replaces ASCII `/` with `\` and strips leading `.\` segments from the pattern. The name is used as supplied and matching leaves both buffers intact.

`CreateSymbolicLinkAsync` follows Go's `Share.Symlink` drive-prefix rule. A colon after one ASCII character gets the `\??\` prefix in the substitute name. For `C:notes`, the reparse record is relative and its print name is `C:notes`. Targets such as `é:notes` and `é:` are relative and use the target as both names. A bare ASCII drive prefix such as `C:` produces `ArgumentException` for `target`, corresponding to Go's `os.ErrInvalid`. [Public API wire checks](../../tests/Smb.Client.Tests/README.md#pinned-go-symlink-target-encoding)

`OpenFileAsync` also accepts `FileMode` and `FileAccess`. The `SmbOpenFlags` overload maps `os.O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREATE`, `O_EXCL`, `O_TRUNC`, `O_APPEND`, and `O_SYNC` to `ReadOnly`, `WriteOnly`, `ReadWrite`, `Create`, `Exclusive`, `Truncate`, `Append`, and `Sync`. Both implementations accept the sync flag without applying any additional SMB open option. `UnixFileMode` supplies the permission bits. Open and chmod use the owner-write bit to control the SMB read-only attribute. Directory creation accepts permissions and uses the normal SMB attribute.

`ReadAsync` and `ReadAtAsync` return the byte count, with a zero-byte `io.EOF` result becoming a zero count. Sequential `WriteAsync` completes after the full buffer is written, and `WriteAtAsync` returns the count. `WriteStringAsync` writes UTF-8 and returns the byte count. Use `WriteAsync` with bytes for the raw string contents that Go can pass to `WriteString`.

The standalone result methods return `SmbReadResult` or `SmbWriteResult` with the reported byte count and an optional exception. A READ that receives `STATUS_END_OF_FILE` before any data returns zero and an `EndOfStreamException`. A short successful reply, including an empty reply, returns its byte count with a null error. The result also has a null error if SMB EOF follows a completed chunk in the same read. A transport disconnect returns zero and a read path error with a transport cause. [Pinned Go read implementation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1100-L1256)

A failed read reports zero even if an earlier chunk filled part of the caller's buffer. A negative starting offset reports `-1` with `ArgumentOutOfRangeException`, wrapped in `SmbPathException` for a sequential read. A failed write reports `-1` with a write path error even when earlier chunks were written. Sequential operations advance the file position by the reported count. Positional operations leave it at its current value. `WriteStringWithResultAsync` counts UTF-8 bytes. [Pinned Go write implementation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1591-L1687)

After `CloseAsync`, empty operations can still complete locally and nonempty operations send a zero file ID. After stream disposal, these methods throw `ObjectDisposedException`. A canceled share context is reported in the result's path error when I/O is needed. Per-call cancellation throws.

For sequential reads and writes, the per-call token can cancel before the file position lock is acquired. Empty reads and writes can complete locally on an open handle after the share context is canceled. A nonempty read canceled by the share context keeps its position. A nonempty sequential write canceled while performing I/O decrements the position by one, matching the effect of Go's `-1` write result.

Directory reads with a positive count return the final partial page, then throw `EndOfStreamException` when no entries remain. A zero or negative count returns all remaining entries, including an empty list at EOF. `SmbPathException` and `SmbLinkException` carry the operation, path or path pair, and inner exception from Go's `os.PathError` and `os.LinkError` contract. Remote access-denied and file-not-found statuses map to `UnauthorizedAccessException` and `FileNotFoundException`, with the original status as an inner `SmbResponseException`. A name collision maps to `SmbAlreadyExistsException`, which carries the status directly. Go returns `os.ErrPermission`, `os.ErrNotExist`, and `os.ErrExist` for these cases.

`SmbFile.ReadDirectoryAsync` and `ReadDirectoryNamesAsync` can read buffered entries or report a known EOF after `CloseAsync` or cancellation of the opening share's context. This also applies to files opened through `SmbDirectoryFileSystem.OpenAsync`. The methods honor per-call cancellation. When a read needs another page after `CloseAsync`, it sends a directory query with a zero file ID. A server error such as `STATUS_INVALID_HANDLE` surfaces in `SmbPathException` with operation `readdir`, the file path, and the server status in `SmbResponseException`. A canceled share context produces the corresponding `SmbContextException` inside the path error. A failed query leaves buffered entries available for a later read. Stream disposal ends directory iteration.

`SmbFile.SeekAsync` with `SeekOrigin.Begin` or `SeekOrigin.Current` uses the local file position, including after `CloseAsync` or when the share's context is canceled. These seeks honor the cancellation token passed to `SeekAsync`. An invalid origin produces an `SmbPathException` carrying the file name, operation `seek`, and an inner `ArgumentOutOfRangeException`. The synchronous `Stream.Seek` reports the argument exception directly. With `SeekOrigin.End`, `SeekAsync` queries the server for the file length and updates the position only after a successful reply. When called after `CloseAsync`, an end-relative seek sends the query with a zero file ID.

`SmbFile.SyncAsync` sends an SMB FLUSH request, using a zero file ID after `CloseAsync`. End-relative seeks and sync honor both share and per-call cancellation. A peer error surfaces in `SmbPathException` with operation `seek` or `sync`, the file path, and the peer's status in the error cause. All `SeekAsync` origins and `SyncAsync` throw `ObjectDisposedException` after stream disposal. `Stream.Seek`, `Position`, `Flush`, and `FlushAsync` require an open handle.

After a successful `SmbFile.CloseAsync`, `StatAsync`, `StatFileSystemAsync`, `TruncateAsync`, and `ChmodAsync` send metadata requests with a zero file ID. `ChmodAsync` sends its set request only if the basic information query succeeds. A peer error such as `STATUS_INVALID_HANDLE` surfaces in `SmbPathException` with the file path and the corresponding operation (`stat`, `statfs`, `truncate`, or `chmod`). The server status is available through `SmbResponseException`. These calls honor both share and per-call cancellation. After stream disposal, valid calls throw `ObjectDisposedException`. `Stream.Length` and `Stream.SetLength` require an open handle.

`SmbCopyResult.BytesCopied` counts bytes from completed stream writes. A buffered copy retries a successful zero-byte SMB read or write at the same offset. SMB EOF completes the copy, as does a zero-byte read from an ordinary .NET source stream. A failed server-side copy reports `-1` and an `SmbLinkException`. On success, `SmbCopyResult.Error` is null. Argument validation and cancellation throw exceptions.

The standalone `ReadFromAsync` and `WriteToAsync` methods and their result variants accept the same open `SmbFile` as both source and destination. Server-side copy uses the starting position as the source offset and the queried EOF as the target offset. If the resume-key request returns `STATUS_NOT_SUPPORTED`, buffered reads and writes advance the shared position in turn. `Stream.CopyToAsync` rejects a destination that is the same handle. [Pinned Go copy methods](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1720-L1877)

After an explicit `CloseAsync`, the standalone copy methods use a zero file ID for requests on the closed handle. A peer rejection during buffered copying appears as a read or write path error, and a peer rejection during server-side copying appears as a copy link error. `Stream.CopyToAsync` requires an open handle, and stream disposal prevents further SMB copy requests from that handle.

`SmbShare.ReadFileAsync` and `SmbDirectoryFileSystem.ReadFileAsync` return the file contents through EOF. If a read fails, including when canceled, `SmbPathException.PartialData` exposes the bytes from completed read windows. A read window can span several SMB READ requests. A failure discards bytes received in that window. The property is empty when no data was completed, such as when the file could not be opened.

After a completed READ returns an SMB error, the client counts the credits granted in the reply. The pinned Go client also refunds its local charge for the failed READ. Under a tight credit limit, the next EOF probe can therefore request different byte counts on the two clients.

Large READ and WRITE requests are split to fit the credits available when each request is sent. Query and IOCTL output windows are capped by the same credit allowance and the negotiated transaction size. A request with an indivisible input larger than the allowance fails locally with `SmbInternalException` as its cause. In a one-credit Samba session, the 64 KiB windows let directory enumeration, file metadata and reparse queries succeed. The pinned Go client can advertise a larger output window than the credits cover, which Samba rejects.

The pinned revision and license are recorded in the repository porting plan and package notices.

`Share.DirFS` returns an `fs.FS` with `fs.StatFS`, `fs.ReadFileFS`, and `fs.GlobFS` capabilities. Use `SmbDirectoryFileSystem.OpenAsync`, `StatAsync`, `ReadFileAsync`, and `GlobAsync` for those operations. The Go file returned by `Open` also implements `fs.ReadDirFile`. Use `SmbFile.ReadDirectoryAsync(count)` for the same paged enumeration, or `SmbDirectoryFileSystem.ReadDirectoryAsync(name)` for a sorted whole-directory listing like `fs.ReadDir`. Managed directory entries are `SmbFileStat` records with `Name`, `IsDirectory`, `IsSymbolicLink`, and the rest of the metadata already available.

`DirFS` applies file paths and glob patterns relative to its root. Globbing applies the Go pattern rules to each configured root component that participates in expansion. For example, `notes[1]` fails to match its own name, so `GlobAsync("*.txt")` returns no matches there. The pinned Go adapter can expand a bracket class or wildcard in the root to a sibling directory. The managed adapter considers only the configured root components and skips glob lookups where `..` would leave the root. As in Go, a failed lookup or open during globbing yields no matches in that directory, including when the context was already canceled. A failure while reading an open directory propagates to the caller. Path components retain the reference SMB normalization and are resolved by the remote share.

## File timestamps

`SmbFileStat` exposes `CreationTimeUnixNanoseconds`, `LastAccessTimeUnixNanoseconds`, `LastWriteTimeUnixNanoseconds`, and `ChangeTimeUnixNanoseconds`. These signed values preserve the full result of go-smb2's FILETIME conversion, including sub-tick precision after signed 64-bit wraparound. `ModificationTimeUnixNanoseconds` aliases the last write time.

For server metadata, the `DateTimeOffset` properties use the client process's local zone, matching go-smb2's use of `time.Unix`. The client selects the offset for the original instant and truncates the represented instant toward the Unix epoch to 100 ns ticks. Public construction and timestamp assignments in a `with` expression preserve the supplied offset and derive nanoseconds from the supplied instant. The four Unix nanosecond properties also accept exact values in object initializers and `with` expressions. These assignments use the same local-time conversion as wire metadata. Record copies carry forward the exact nanoseconds and offsets of the other timestamps.

`DateTimeOffset` accepts whole-minute offsets from −14 to +14 hours. The client uses the offset supplied by the platform's `TimeZoneInfo` data. For example, at `1905-01-02T03:04:05.123456700Z` in `Asia/Kolkata`, Go with IANA data uses `+05:21:10` and displays `08:25:15.123456700`. On Linux with .NET 10, `TimeZoneInfo` supplies `+05:22` and the client displays `08:26:05.123456700`. Both report `-2051124954876543300` Unix nanoseconds. [Timestamp verification](../../tests/Smb.Client.Tests/README.md#local-file-timestamps-on-samba)

Use `SetTimesAsync` with `DateTimeOffset` values or pass the signed Unix nanoseconds directly to `SetTimesUnixNanosecondsAsync`. The client truncates nanoseconds toward zero when encoding the access and modification times in SMB's 100 ns units.

```csharp
SmbFileStat stat = await share.StatAsync(source, cancellationToken);
await share.SetTimesUnixNanosecondsAsync(destination, stat.LastAccessTimeUnixNanoseconds,
    stat.LastWriteTimeUnixNanoseconds, cancellationToken);
```
