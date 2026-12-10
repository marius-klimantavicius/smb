# Smb.Client

Smb.Client is a .NET 10 library for SMB 2.0.2, 2.1, 3.0, 3.0.2, and 3.1.1 over Direct TCP. It depends on the repository's Kerberos, SMB transport, wire, authentication, and cryptography libraries. Each connection carries one authenticated session and any number of mounted shares. A DFS namespace can open additional connections for referred shares.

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

Use `Dialer.DialAsync` to start from an already-connected socket or a duplex stream. The dial validates its settings before taking ownership. After validation, a failed or canceled dial closes the socket or stream by default. On success, the session owns the transport and closes it on disposal. Use `LogoffAsync` to send the protocol logoff. A peer rejection leaves the session available for a retry. After the peer confirms success, transport close errors can be observed through `DisposeAsync`. [Logoff behavior](../../tests/Smb.Client.Tests/README.md#session-logoff)

With `leaveOpen: true`, the caller keeps ownership of the supplied stream. A failed or canceled dial stops its reader and writer before returning. The caller can then read any remaining bytes, including data that follows a complete rejected handshake reply. Cancellation can occur after part of an in-flight frame has already been consumed. After a successful dial, wait for session disposal or successful logoff before resuming direct I/O on the stream. Use a stream whose asynchronous I/O honors cancellation so the client can release it promptly. [Dial transport ownership checks](../../tests/Smb.Client.Tests/README.md#dial-transport-ownership)

`SmbFile` implements `Stream`. `ReadAtAsync` and `WriteAtAsync` use independent positions and can run concurrently. Dispose files before unmounting their share.

`SmbShare.UnmountAsync` sends TREE_DISCONNECT for the same tree on each explicit call, including through views created by `WithContext` or `WithDeadline`. It honors the view's context and the per-call cancellation token. The peer's reply determines the result. A peer that has already removed the tree can return `STATUS_NETWORK_NAME_DELETED`, which surfaces as `SmbResponseException`. If cancellation ends the wait for a sent request, the peer may still disconnect the tree before a retry.

After a successful `UnmountAsync`, file and directory requests through the share, its context views, and existing `SmbFile` handles still use the original tree ID. Local argument checks and cancellation still apply. For requests sent to the peer, its reply determines the result. A server that removed the tree typically returns `STATUS_NETWORK_NAME_DELETED`, which path-based operations expose as the cause of an `SmbPathException`.

`SmbShare.DisposeAsync` uses a separate cleanup context. Once an explicit unmount or disposal receives a valid success reply, subsequent disposal calls on the share or its views complete without sending another TREE_DISCONNECT. After disposal completes, ordinary SMB requests through those views and existing handles fail locally.

If an open `SmbFile` becomes unreachable, collection schedules a best-effort CLOSE using the file's opening share context. A successful CLOSE suppresses that cleanup. Use `await using` or await `CloseAsync` when the next operation depends on the handle being released.

## Windows single sign-on

On Windows, use `WindowsKerberosInitiator` to open a share with the current Windows identity. Specify the server's DNS name so Windows can obtain a ticket for its CIFS service principal.

```csharp
using Smb.Authentication;
using Smb.Client;

using var credentials = new WindowsKerberosInitiator();
var dialer = new Dialer { Initiator = credentials };
await using var file = await dialer.OpenUncAsync(@"\\files.example.com\reports\summary.csv", cancellationToken: cancellationToken);
```

The initiator captures the calling identity at construction, including an impersonated identity. DFS referrals use the same credentials for each target's CIFS principal. Windows manages the logon session's Kerberos tickets.

## Kerberos keytab authentication

Load the keytab for the **client account** and use its principal name and realm when creating the Kerberos client. Use the share server's DNS name in the UNC path so the dialer can request the corresponding CIFS service ticket.

```csharp
using Smb.Authentication;
using Smb.Client;
using Smb.Kerberos;

await using var kerberos = KerberosClient.WithKeytab(
    username: "share-reader", realm: "EXAMPLE.COM",
    keytab: Keytab.Load(keytabPath), configuration: KerberosConfiguration.Load(krb5ConfigPath));
var dialer = new Dialer { Initiator = new KerberosInitiator(kerberos) };

await using var file = await dialer.OpenUncAsync(
    @"\\files.example.com\documents\report.txt", cancellationToken: cancellationToken);
```

The same dialer works with `ConnectAsync` and `MountAsync`. It obtains tickets on demand and verifies the server's mutual-authentication reply. Keep the Kerberos client alive while using the dialer or any sessions that may follow DFS referrals. For a preconnected transport, use the stream overload of `DialAsync` with the server's DNS name to select its service principal.

## DFS namespaces

With a configured dialer, pass a full UNC path to open a file or directory. The handle owns the connections opened for that call.

```csharp
await using var directory = await dialer.OpenUncAsync(@"\\domain.net\apps\share", cancellationToken: cancellationToken);
var entries = await directory.ReadDirectoryAsync(cancellationToken: cancellationToken);
```

The library uses the machine's DNS resolvers to query `_ldap._tcp.dc._msdcs.domain.net`. It connects to a discovered controller over SMB, requests the root targets for `\\domain.net\apps`, and asks the selected namespace server for any link referrals. DNS must be able to resolve the advertised controller and target names. Ordinary server shares and standalone namespaces can be opened directly using the same API. Pass `port` to override the default SMB port of 445.

To inspect which namespace servers the root referral offers this client, pass the same UNC path.

```csharp
var rootTargets = await dialer.GetDfsRootTargetsAsync(@"\\domain.net\apps\share", cancellationToken: cancellationToken);
```

For several operations through a known server, use `ConnectAsync` and `MountAsync` to reuse a session and share.

File and directory operations use paths relative to the namespace root. The client follows root and link referrals, including links to other namespaces. It caches link referrals for the server's TTL and tries alternate targets when a target is unavailable. Rename requires both paths to resolve to the same share. Unmount disconnects the namespace root and its referred data trees. Disposing or logging off the session closes its referral connections. [DFS wire protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsc/7186a5d0-5482-4b1d-b23d-211363b8cde2)

For servers that advertise DFS, share paths use the supplied hostname or the address of a preconnected socket without its port. Referral connections use the original TCP port, or port 445 for sessions dialed over a supplied stream. With NTLM, the session retains credentials for authenticating to referral targets. With Kerberos, each controller and referral target uses its own `cifs/hostname` service ticket. To select credentials per server, implement `IAuthenticationInitiator.CreateForHost(host)` on the dialer's initiator. It receives the hostname for each connection, including discovered controllers and referral targets. By default, keep the configured initiator available while its sessions may follow referrals. If each host exchange can select credentials for any other host independently, implement `HostExchangesCanCreateForOtherHosts` to return `true`. The session then owns the origin exchange and uses it to create referral exchanges.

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

Pass the error returned by the operation to `SmbFileErrors.IsTimeout`. Like Go’s `os.IsTimeout`, it inspects the cause of an outer path or link error. Path errors forward the timeout check to their cause. A transport wrapper keeps its own error classification. A caller catching `SmbPathException` can also read its `IsTimeout` property.

An expired deadline can prevent a request from being sent or end the local wait for an outstanding request. Notification depends on the timer's resolution and scheduling. Once the connection has accepted an outgoing frame, the connection finishes sending it even if the caller cancels. Later requests and cleanup use the same ordered sender. The server can still complete the canceled request. A successful share metadata operation such as `StatAsync` or `SetTimesAsync` waits for CLOSE using the opening share’s context. Canceling that context ends the wait. Canceling only the per-call token while CLOSE is pending lets cleanup finish. Best-effort cleanup after a failed operation and explicit stream disposal can still wait for the server after a deadline expires. Local seeks and glob lookups follow the cancellation behavior described below. The managed context carries a deadline and cancellation, and has no equivalent to Go context values.

Rename, readlink, symlink, truncate, timestamp, permission, and filesystem-capacity operations use the opening share’s context for cleanup. When that context ends during QUERY_INFO, SET_INFO, or IOCTL, the client returns the operation's cancellation and sends no further cleanup requests. An interrupted symlink can leave a placeholder if the server created it. When only the per-call token is canceled, the client still attempts CLOSE and, for symlink creation, marks the placeholder for deletion before closing it.

When an append open succeeds, the client queries the file length to set the initial position. If the opening share’s context is canceled during that query, `OpenFileAsync` returns the handle at position zero, matching go-smb2. Canceling the explicit per-call token during the query closes the handle and reports cancellation.

During whole-file reads and writes, deferred CLOSE uses the opening share context. Share cancellation returns the original I/O error promptly. The server can retain the open handle until tree disconnect. Canceling only the .NET call token allows the live share to finish cleanup. A failed whole-file read exposes its completed prefix through `SmbPathException.PartialData`.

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
| `Share.Readlink`, `Share.Symlink`, `Share.Lstat`, `Share.Stat`, `Share.Truncate`, `Share.Chtimes`, `Share.Chmod` | `ReadLinkAsync` or `ReadLinkWithResultAsync`, `CreateSymbolicLinkAsync`, `LstatAsync`, `StatAsync`, `TruncateAsync`, `SetTimesAsync` or `SetTimesUnixNanosecondsAsync`, `ChmodAsync` |
| `Share.ReadDir`, `Share.ReadFile`, `Share.WriteFile`, `Share.Statfs`, `Share.Glob`, `Share.DirFS` | `ReadDirectoryAsync`, `ReadFileAsync` or `ReadFileWithResultAsync`, `WriteFileAsync`, `StatFileSystemAsync`, `GlobAsync` or `GlobOrNullAsync`, `DirFS` |
| `File`, `File.Close`, `File.Name`, `File.Read`, `File.ReadAt`, `File.Write`, `File.WriteAt`, `File.WriteString` | `SmbFile` with `CloseAsync`, `Name`, `ReadWithResultAsync`, `ReadAtWithResultAsync`, `WriteWithResultAsync`, `WriteAtWithResultAsync`, and `WriteStringWithResultAsync`. Once the handle is closed, `CloseAsync` throws `SmbPathException` with operation `close`, the file name, and an inner `ObjectDisposedException`, corresponding to Go's `os.PathError` wrapping `os.ErrInvalid`. `Stream.Close`, `Dispose`, and `DisposeAsync` are idempotent. |
| `File.Readdir`, `File.Readdirnames` | `ReadDirectoryWithResultAsync` and `ReadDirectoryNamesWithResultAsync` return the entries and error. `ReadDirectoryAsync` and `ReadDirectoryNamesAsync` throw on error. |
| `File.Seek`, `File.Stat`, `File.Statfs`, `File.Sync`, `File.Truncate`, `File.Chmod` | `SeekAsync`, `SeekWithResultAsync`, `StatAsync`, `StatFileSystemAsync`, `SyncAsync`, `TruncateAsync`, `ChmodAsync` |
| `File.ReadFrom`, `File.WriteTo` | `ReadFromWithResultAsync` and `WriteToWithResultAsync` accept streams. `ReadFromCountedAsync` and `WriteToCountedAsync` accept callbacks that return a count and an error together. `ReadFromAsync`, `WriteToAsync`, and `CopyToAsync` throw on failure. |
| `FileStat`, `FileStat.FileName`, `FileStat.Name`, `FileStat.EndOfFile`, `FileStat.Size`, `FileStat.AllocationSize`, `FileStat.FileAttributes` | `SmbFileStat` with `Name` for both Go name members, `EndOfFile`, `Size`, `AllocationSize`, and `FileAttributes` (the .NET enum carries the SMB attribute bits). |
| `FileStat.CreationTime`, `FileStat.LastAccessTime`, `FileStat.LastWriteTime`, `FileStat.ChangeTime`, `FileStat.ModTime` | The same-named `DateTimeOffset` properties and `ModificationTime` for `ModTime`. Each has a corresponding `UnixNanoseconds` property. See [File timestamps](#file-timestamps). |
| `FileStat.Sys`, `FileStat.Mode`, `FileStat.IsDir` | Stat calls return `SmbFileStat` directly. `GoFileMode` returns the complete Go `os.FileMode` as a `uint`. `Mode` returns the permission bits as `UnixFileMode`. `IsDirectory` maps to `IsDir`, and `IsSymbolicLink` reports the symlink bit. See [File modes](#file-modes). |
| `FileFsInfo`, `FileFsInfo.BlockSize`, `FileFsInfo.FragmentSize`, `FileFsInfo.TotalBlockCount`, `FileFsInfo.FreeBlockCount`, `FileFsInfo.AvailableBlockCount` | `ISmbFileSystemInfo` with the same-named get-only `ulong` properties, which consumers can implement. `SmbShare.StatFileSystemAsync` and `SmbFile.StatFileSystemAsync` return `SmbFileSystemInfo`, which implements the interface. `BlockSize` is bytes per sector and `FragmentSize` is sectors per allocation unit. `TotalBlockCount` reports the volume's total allocation units, `FreeBlockCount` reports the actual free allocation units on the volume, and `AvailableBlockCount` reports the allocation units available to the caller. |
| `TransportError`, `TransportError.Err`, `TransportError.Error` | `SmbTransportException` retains its constructor cause in `InnerException`. Assign `Cause` to replace the reported error. Reading `Message` formats the current cause, or `connection error: <nil>` for a null cause. Path and link exceptions likewise reflect edits to their nested error text. |
| `InternalError`, `InternalError.Message`, `InternalError.Error` | `SmbInternalException`. The parameterless constructor initializes the writable `string RawMessage` to the empty string. The other constructor takes an initial message. Each read of `Message` prepends `"internal error: "` to the current raw text. |
| `InvalidResponseError`, `InvalidResponseError.Message`, `InvalidResponseError.Error` | `SmbInvalidResponseException`. The parameterless constructor initializes the writable `string RawMessage` to the empty string. The other constructor takes an initial message and an optional `InnerException`. Each read of `Message` prepends `"invalid response error: "` to the current raw text. |
| `ResponseError`, `ResponseError.Code`, `ResponseError.Error` | `SmbResponseException`. The parameterless constructor initializes the writable `uint Status` to zero and `ErrorData` to an empty list. The other constructor takes an initial status and optional response data. Each read of `Message` prepends `"response error: "` to the description of the current status. For an unknown status, it returns just that prefix, including the trailing space. `ErrorData` exposes response data held privately by Go. |
| `ContextError`, `ContextError.Err`, `ContextError.Error`, `ContextError.Timeout` | `SmbContextException.Cause` is writable. Live operations set it to `SmbContextException.Canceled` or `DeadlineExceeded`. `Message` reads the current cause and throws `InvalidOperationException` when it is null. `IsTimeout` recognizes the deadline sentinel and retains the existing timeout classification for a cancellation passed to the public constructor. `InnerException` and `CancellationToken` retain the original .NET cancellation details. |
| `NORMALIZE_PATH`, `PathSeparator`, `IsPathSeparator`, `Match`, `ErrBadPattern` | `SmbPath.NormalizePaths`, `PathSeparator`, `IsPathSeparator`, `MatchWithResult` for .NET text, `MatchBytesWithResult` for Go's arbitrary byte strings, and the shared `SmbErrors.BadPattern`. `Match` and `MatchBytes` throw `SmbBadPatternException` on a syntax error. Normalization is enabled by default and the separator is `\`. `IsPathSeparator(char)` accepts .NET text and `IsPathSeparatorByte(byte)` accepts the pinned Go function’s full input range. |
| Deprecated `Client`, `RemoteFileSystem`, `RemoteFile`, `RemoteFileStat`, `MaxReadSizeLimit` | `SmbSession`, `SmbShare`, `SmbFile`, `SmbFileStat`, obsolete `SmbFile.MaxReadSizeLimit` (`0x100000`). C# consumers can define a source alias with `using`. |

Reuse a `Dialer` with a fresh connection for each session. Assigning `Dialer.Negotiator` copies the supplied values, matching Go's struct assignment. Reading the property gives access to the dialer's current options, so `dialer.Negotiator.SpecifiedDialect = SmbDialect.Smb210` changes the next dial. These options are captured together with the credit balance and initiator reference when each call starts. Complete edits before starting the call that should use them. On an SMB wildcard response the client offers SMB 2.1 again, including for repeated wildcards. As in Go, the reusable dialer remembers 2.1 for the next connection. If the caller has meanwhile selected a different dialect or replaced the negotiator, the next dial uses those settings. [Pinned dial options](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L21-L73) · [Pinned negotiation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L17-L146) · [Reuse fixtures](../../tests/Smb.Client.Tests/README.md#dialer-reconfiguration)

Object initializers still compile. Rebuild assemblies that called the former `init` accessors before deploying the updated library.

`SmbPath.MatchWithResult` and `MatchBytesWithResult` return an `SmbMatchResult` with `Matched` and `Error`. A match returns `(true, null)` and a mismatch returns `(false, null)`. When matching encounters a malformed class, it returns `(false, SmbErrors.BadPattern)`. Compare the error by reference, as with Go's `ErrBadPattern`. Each call to the throwing `Match` or `MatchBytes` API that reports a syntax error throws a fresh `SmbBadPatternException`.

```csharp
using Smb.Client;

var (matched, error) = SmbPath.MatchWithResult("reports/*.txt", @"reports\June.txt");
if (ReferenceEquals(error, SmbErrors.BadPattern))
    Console.WriteLine(SmbErrors.BadPattern.Message);
else if (matched)
    Console.WriteLine("Matched");
```

The byte APIs compare literals byte for byte. The `?` wildcard and character classes consume one UTF-8 scalar from the name, treating each malformed byte as U+FFFD. Invalid UTF-8 in a class makes it malformed. With `NormalizePaths` enabled, matching replaces ASCII `/` with `\` and strips leading `.\` segments from the pattern. Matching uses the name as supplied and leaves both buffers intact. A malformed class in the current chunk can surface after a mismatch, as in `x[` against `y`. A mismatch in an earlier chunk can leave a later class unchecked, as in `x*[` against `y`. [Pinned Go comparison](../../tests/Smb.Client.Tests/README.md#standalone-match-results)

`CreateSymbolicLinkAsync` follows Go's `Share.Symlink` drive-prefix rule. A colon after one ASCII character gets the `\??\` prefix in the substitute name. For `C:notes`, the reparse record is relative and its print name is `C:notes`. Targets such as `é:notes` and `é:` are relative and use the target as both names. A bare ASCII drive prefix such as `C:` produces `ArgumentException` for `target`, corresponding to Go's `os.ErrInvalid`. [Public API wire checks](../../tests/Smb.Client.Tests/README.md#pinned-go-symlink-target-encoding)

`OpenFileAsync` also accepts `FileMode` and `FileAccess`. The `SmbOpenFlags` overload maps `os.O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREATE`, `O_EXCL`, `O_TRUNC`, `O_APPEND`, and `O_SYNC` to `ReadOnly`, `WriteOnly`, `ReadWrite`, `Create`, `Exclusive`, `Truncate`, `Append`, and `Sync`. Both implementations accept the sync flag without applying any additional SMB open option. `UnixFileMode` supplies the permission bits. Open and chmod use the owner-write bit to control the SMB read-only attribute. Directory creation accepts permissions and uses the normal SMB attribute.

`ReadAsync` and `ReadAtAsync` return the byte count, with a zero-byte `io.EOF` result becoming a zero count. Sequential `WriteAsync` completes after the full buffer is written, and `WriteAtAsync` returns the count. Both report a successful WRITE acknowledgement of zero bytes as an invalid response.

`WriteFileAsync` and `WriteStringAsync` retry a successful zero-byte WRITE acknowledgement at the same offset. A partial acknowledgement advances the next request by the number of bytes the server accepted. `WriteFileAsync` closes its handle after the write attempt and gives a write error precedence over a close error. `WriteStringAsync` returns the UTF-8 byte count on success and throws on failure. After `CloseAsync`, an empty string can still complete locally and a nonempty write uses a zero file ID. Stream disposal ends string writes. Use `WriteWithResultAsync` for the raw bytes that Go can pass to `WriteString`.

The standalone result methods return `SmbReadResult` or `SmbWriteResult` with the reported byte count and an optional exception. A READ that receives `STATUS_END_OF_FILE` before any data returns zero and `SmbErrors.EndOfFile`, a shared `EndOfStreamException` with the message `EOF`. Compare the returned `Error` by reference to `SmbErrors.EndOfFile`, as with Go's `io.EOF`. A short successful reply, including an empty reply, returns its byte count with a null error. The result also has a null error if SMB EOF follows a completed chunk in the same read. A transport disconnect returns zero and a read path error with a transport cause. [Pinned Go read implementation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1100-L1256)

A failed read reports zero even if an earlier chunk filled part of the caller's buffer. A negative starting offset reports `-1` with `ArgumentOutOfRangeException`, wrapped in `SmbPathException` for a sequential read. A failed write reports `-1` with a write path error even when earlier chunks were written. Sequential operations advance the file position by the reported count. Positional operations leave it at its current value. `WriteStringWithResultAsync` counts UTF-8 bytes. [Pinned Go write implementation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1591-L1687)

After `CloseAsync`, empty operations can still complete locally and nonempty operations send a zero file ID. After stream disposal, these methods throw `ObjectDisposedException`. A canceled share context is reported in the result's path error when I/O is needed. Per-call cancellation throws.

For sequential reads and writes, the per-call token can cancel before the file position lock is acquired. Empty reads and writes can complete locally on an open handle after the share context is canceled. A nonempty read canceled by the share context keeps its position. A nonempty sequential write canceled while performing I/O decrements the position by one, matching the effect of Go's `-1` write result.

Directory reads with a positive count return the final partial page, then throw `EndOfStreamException` when no entries remain. A zero or negative count returns all remaining entries, including an empty list at EOF. `SmbPathException` and `SmbLinkException` carry the operation, path or path pair, and inner exception from Go's `os.PathError` and `os.LinkError` contract. Remote access-denied and file-not-found statuses map to `UnauthorizedAccessException` and `FileNotFoundException`, with the original status as an inner `SmbResponseException`. A name collision maps to `SmbAlreadyExistsException`, which carries the status directly. Use `SmbFileErrors.IsPermission`, `IsNotExist`, and `IsExist` on the returned error. Like the Go `os` predicates, each inspects at most one path or link wrapper. A missing file reported by the underlying transport therefore propagates as a connection failure during recursive removal.

`ReadDirectoryWithResultAsync` and `ReadDirectoryNamesWithResultAsync` return `SmbDirectoryReadResult<T>` with `Entries` and `Error`. At EOF for a positive count, both return the same `SmbErrors.EndOfFile` used by file read results. A metadata read on a file opened directly from the share returns an empty `Entries` list. A names read or a metadata read on a file opened through `DirFS` returns null `Entries`, corresponding to Go's nil slice. All successful reads return a list, including an empty list for a nonpositive count at EOF. A failed query returns null `Entries` with its `readdir` path error. [Pinned Go comparison](../../tests/Smb.Client.Tests/README.md#pinned-go-directory-iteration)

All four handle methods can read buffered entries or report a known EOF after `CloseAsync` or cancellation of the opening share's context. Per-call cancellation throws and stream disposal ends directory iteration. When a read needs another page after `CloseAsync`, it sends a directory query with a zero file ID. A server error such as `STATUS_INVALID_HANDLE` surfaces in `SmbPathException` with operation `readdir`, the file path, and the server status in `SmbResponseException`. A canceled share context produces the corresponding `SmbContextException` inside the path error. A failed query leaves buffered entries available for a later read.

Use `SmbFileErrors.IsInvalidArgument(error)` to recognize the local errors that go-smb2 reports as `os.ErrInvalid`. It accepts a direct error or one wrapped in `SmbPathException` or `SmbLinkException`. A negative file offset or truncate size, an unknown seek origin, a bare drive-letter symlink target, and repeated explicit close all carry the cause text `invalid argument`. The .NET exceptions retain their parameter or object names. A server reply with `STATUS_INVALID_PARAMETER` is a distinct remote outcome. [Pinned comparison](../../tests/Smb.Client.Tests/Reference/file-io-results_test.go)

`SmbFile.SeekAsync` with `SeekOrigin.Begin` or `SeekOrigin.Current` uses the local file position, including after `CloseAsync` or when the share's context is canceled. These seeks honor the cancellation token passed to `SeekAsync`. An invalid origin produces an `SmbPathException` carrying the file name, operation `seek`, and an inner `ArgumentOutOfRangeException`. On an open stream, `Stream.Position` and beginning- or current-relative `Stream.Seek` also use the local position after share cancellation. The synchronous `Stream.Seek` reports an invalid origin as an argument exception directly. With `SeekOrigin.End`, `SeekAsync` queries the server for the file length and updates the position only after a successful reply. When called after `CloseAsync`, an end-relative seek sends the query with a zero file ID.

`SeekWithResultAsync` returns the position and the seek error together. A successful seek to offset -1 returns `(-1, null)`. A failed seek returns `(-1, error)` and preserves the previous position. Per-call cancellation and disposal throw through the same path as `SeekAsync`.

`SmbFile.SyncAsync` sends an SMB FLUSH request, using a zero file ID after `CloseAsync`. End-relative seeks and sync honor both share and per-call cancellation. A peer error surfaces in `SmbPathException` with operation `seek` or `sync`, the file path, and the peer's status in the error cause. All `SeekAsync` origins and `SyncAsync` throw `ObjectDisposedException` after stream disposal. `Stream.Seek`, `Position`, `Flush`, and `FlushAsync` require an open handle.

After a successful `SmbFile.CloseAsync`, `StatAsync`, `StatFileSystemAsync`, `TruncateAsync`, and `ChmodAsync` send metadata requests with a zero file ID. `ChmodAsync` sends its set request only if the basic information query succeeds. A peer error such as `STATUS_INVALID_HANDLE` surfaces in `SmbPathException` with the file path and the corresponding operation (`stat`, `statfs`, `truncate`, or `chmod`). The server status is available through `SmbResponseException`. These calls honor both share and per-call cancellation. After stream disposal, valid calls throw `ObjectDisposedException`. `Stream.Length` and `Stream.SetLength` require an open handle. Reading `Length` queries the server under the opening share’s context. Cancellation or deadline expiry interrupts a pending lookup and causes later lookups to throw `SmbContextException` before sending a request.

`SmbCopyResult.BytesCopied` counts bytes reported as accepted by the destination. A buffered copy retries a successful zero-byte SMB read or write at the same offset. SMB EOF completes the copy, as does a zero-byte read from an ordinary .NET source stream. A failed server-side copy reports `-1` and an `SmbLinkException`. On success, `SmbCopyResult.Error` is null. Argument validation and per-call cancellation throw exceptions.

If an ordinary source or destination stream cancels its own I/O while the copy's token is still active, `ReadFromWithResultAsync` and `WriteToWithResultAsync` return the original stream exception together with the byte count from completed writes. A throwing `Stream.WriteAsync` supplies no count for its current call. The result counts earlier writes, and the SMB source position includes the full chunk already read.

If the connection closes during a file read, the result carries a `SmbPathException` whose inner `SmbTransportException.Cause` describes where the read stopped. Compare the cause by reference with `SmbErrors.EndOfFile` for EOF between frames or at the start of a frame payload. A partial header or payload gives `SmbErrors.UnexpectedEndOfFile`. An ordinary SMB end-of-file reply returns `SmbErrors.EndOfFile` directly from a file read result.

`WriteToCountedAsync` accepts a callback that returns `SmbWriteResult`. The copy adds the reported count and returns the writer's error, if any. A short count with no error returns `SmbErrors.ShortWrite`, a shared `IOException` with the message `short write`. Compare it by reference, as with Go's `io.ErrShortWrite`. The SMB source position includes the full chunk read. `ReadFromCountedAsync` accepts a callback that returns `SmbReadResult`. The copy writes any bytes reported alongside an error before returning it. An error from the SMB write takes precedence. Return `SmbErrors.EndOfFile` from the reader to complete the copy successfully. A separately constructed `EndOfStreamException` or an error wrapping EOF reaches the caller with its identity intact, including when the reader reports zero bytes. A zero count and null error retries the reader.

Both callbacks receive the per-call token and can use the supplied buffer until they return. A valid count is between zero and the supplied buffer length, or `-1` with an error to signal that no bytes were transferred. An out-of-range count throws `ArgumentOutOfRangeException`. A callback can return its own cancellation error with a count while the per-call token remains active. The SMB handle uses its opening share context for its I/O. [Pinned Go copy loop](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1693-L1718)

A buffered download through `SmbFile.CopyToAsync` also retries an empty successful SMB READ at the current offset. It writes subsequent bytes to the destination and completes when the server reports EOF.

In `ReadFromWithResultAsync` and `WriteToWithResultAsync`, each SMB handle uses its opening share context for its own I/O. Ordinary .NET streams receive the per-call token. When a share context is canceled or expires, a buffered copy returns the count from completed writes and a `read` or `write` path error with an `SmbContextException` cause. A canceled SMB read keeps its position. A canceled SMB write that reaches I/O moves its position back by one, including when the server already acknowledged part of that write. A server-side copy reports share cancellation as a `copy` link error. The throwing `ReadFromAsync` and `WriteToAsync` methods propagate these errors as exceptions.

The standalone `ReadFromAsync` and `WriteToAsync` methods and their result variants accept the same open `SmbFile` as both source and destination. Server-side copy uses the starting position as the source offset and the queried EOF as the target offset. If the resume-key request returns `STATUS_NOT_SUPPORTED`, buffered reads and writes advance the shared position in turn. `Stream.CopyToAsync` rejects a destination that is the same handle. [Pinned Go copy methods](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L1720-L1877)

After an explicit `CloseAsync`, the standalone copy methods use a zero file ID for requests on the closed handle. A peer rejection during buffered copying appears as a read or write path error, and a peer rejection during server-side copying appears as a copy link error. `Stream.CopyToAsync` requires an open handle, and stream disposal prevents further SMB copy requests from that handle.

`SmbShare.ReadFileAsync` and `SmbDirectoryFileSystem.ReadFileAsync` return the file contents through EOF. If a read fails, including when canceled, `SmbPathException.PartialData` exposes the bytes from completed read windows. A read window can span several SMB READ requests. A failure discards bytes received in that window. The property is empty when no data was completed, such as when the file could not be opened.

Use `ReadFileWithResultAsync` on either a share or its `DirFS` adapter to inspect both `Data` and `Error`. A failed open returns null data. After opening, an immediate read failure returns an empty array and the read error. A later failure returns the bytes from completed windows. An empty file returns an empty array with no error. Per-call cancellation during open or read throws a path exception. Cancellation through the share context returns the path error in the result.

`SmbShare.ReadLinkWithResultAsync` returns the decoded target with a null `Error` after the handle closes. An ordinary failure, including a missing link, a failed CLOSE, or share context cancellation, returns an empty `Target` with the `readlink` path error. Per-call cancellation during open or the reparse query and local disposal failures throw. `ReadLinkAsync` throws the path error on operation failure. [Pinned Go Readlink](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L372-L429)

If the opening share’s context ends while a whole-file CLOSE is pending, `ReadFileAsync` returns the completed contents after EOF and `WriteFileAsync` reports a `close` path error after a successful write. An earlier read or write error takes precedence. Canceling only the per-call token during CLOSE allows cleanup to finish.

After a READ returns an SMB error, both clients apply the peer's credit grant and refund the failed operation's borrowed credits up to the configured balance limit. This includes a READ that reports EOF.

Large READ and WRITE requests are split to fit the credits available when each request is sent. A request with an indivisible input larger than the allowance fails locally with `SmbInternalException` as its cause.

Directory queries, `SmbFile.StatAsync` and `SmbShare.ReadLinkAsync` use go-smb2 v1.1.0 output sizing by default. They advertise the negotiated transaction limit, capped at 1 MiB with large MTU or 64 KiB without it. The credit charge and request still reflect the connection's credit accounting. With large MTU and one credit, Samba can return `STATUS_INVALID_PARAMETER` for the larger window. Set `Dialer.UseNegotiatedFileOutputSizes = false` to also cap these output windows by the available credits. This requests at most 64 KiB with one credit. Each dial or connect call captures the option at entry. [Paired wire results](../../tests/Smb.Client.Tests/README.md#peer-granted-credit-limits)

The pinned revision and license are recorded in the repository porting plan and package notices.

`Share.DirFS` returns an `fs.FS` with `fs.StatFS`, `fs.ReadFileFS`, and `fs.GlobFS` capabilities. Use `SmbDirectoryFileSystem.OpenAsync`, `StatAsync`, `ReadFileAsync`, and `GlobAsync` for those operations. The Go file returned by `Open` also implements `fs.ReadDirFile`. On a file opened through `DirFS`, use `ReadDirectoryWithResultAsync(count)` for the same paged result, or `ReadDirectoryAsync(count)` for throwing enumeration. Use `SmbDirectoryFileSystem.ReadDirectoryAsync(name)` for a sorted whole-directory listing like `fs.ReadDir`. Managed directory entries are `SmbFileStat` records. Read `GoFileType` for the type bits corresponding to Go’s `DirEntry.Type()`. An entry holds its metadata after the directory closes. To edit that metadata locally, use an expression such as `entry.UpdateFrom(entry with { Name = "renamed" })`. Every reference to that entry sees the new name. A record previously copied with `with` keeps its own values. `UpdateFrom` copies all four timestamps, including their UTC offsets and sub-tick precision, and sends no SMB request.

`DirFS` applies file paths and glob patterns relative to its root. Globbing applies the Go pattern rules to each configured root component that participates in expansion. For example, `notes[1]` fails to match its own name, so `GlobAsync("*.txt")` returns no matches there. The pinned Go adapter can expand a bracket class or wildcard in the root to a sibling directory. The managed adapter considers only the configured root components and skips glob lookups where `..` would leave the root. As in Go, a failed lookup or open during globbing yields no matches in that directory, including when the context was already canceled. A failure while reading an open directory propagates to the caller. Path components retain the reference SMB normalization and are resolved by the remote share.

On both `SmbShare` and `SmbDirectoryFileSystem`, use `GlobOrNullAsync` to distinguish a Go nil result from an explicit empty slice. A missing literal or an ordinary search with no matches returns null. `STATUS_NO_SUCH_FILE` from a directory query resets the matches at that expansion level to an empty list. `GlobAsync` always returns a list on success, including when there are no matches. [Glob result comparison](../../tests/Smb.Client.Tests/README.md#nil-and-empty-glob-results)

Canceling the opening share context during QUERY_DIRECTORY makes `ReadDirectoryAsync(name)` and `GlobAsync(pattern)` return a `readdir` path error immediately, as in pinned Go. The canceled context also applies to the deferred CLOSE, so the remote directory handle can stay open until tree disconnect. Canceling only the .NET per-call token keeps the share available for CLOSE, and the call waits for that cleanup before returning its original error.

Calling `destination.ReadFromWithResultAsync(source)` with a source opened through `DirFS` uses buffered copying. Calling `source.WriteToWithResultAsync(destination)` or `source.CopyToAsync(destination)` on that same source can still use server-side copy to a destination opened directly on the same share, matching Go’s promoted `WriteTo` and `io.Copy`. A destination opened through `DirFS` also uses buffered copying when passed to `WriteToWithResultAsync` or `CopyToAsync`. [Copy comparison](../../tests/Smb.Client.Tests/README.md#standalone-file-io-results)

## File modes

`new SmbFileStat()` represents Go's zero-valued `FileStat`. The public parameterless constructor also supports generic callers with a `new()` constraint. Its name is empty, both sizes and attributes are zero, and all four timestamps are midnight UTC on January 1 of year 1. Callers can supply individual constructor arguments, for example `new SmbFileStat(Name: "docs", FileAttributes: FileAttributes.Directory)`.

`SmbFileStat.GoFileMode` combines the Unix permission bits with Go's `os.ModeDir` (`0x80000000`) for the SMB directory attribute and `os.ModeSymlink` (`0x08000000`) for the reparse-point attribute. Read-only entries have `0444` permissions and writable entries have `0666` (octal). The directory attribute adds `0111` in both cases. The type bits accumulate independently, so a directory reparse point has both bits and retains the execute permissions. All other SMB attributes leave the mode bits alone. The same projection applies to path stat and lstat, directory entries, and open-handle stat. [Pinned `FileStat.Mode`](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L2091-L2117) · [Packaged comparison](../../tests/Smb.Client.Tests/README.md#pinned-go-file-modes)

## File timestamps

`SmbFileStat` exposes `CreationTimeUnixNanoseconds`, `LastAccessTimeUnixNanoseconds`, `LastWriteTimeUnixNanoseconds`, and `ChangeTimeUnixNanoseconds`. These signed values preserve the full result of go-smb2's FILETIME conversion, including sub-tick precision after signed 64-bit wraparound. `ModificationTimeUnixNanoseconds` aliases the last write time.

For server metadata, the `DateTimeOffset` properties use the client process's local zone, matching go-smb2's use of `time.Unix`. The client selects the offset for the original instant and truncates the represented instant toward the Unix epoch to 100 ns ticks. Public construction and timestamp assignments in a `with` expression preserve the supplied offset and derive nanoseconds from the supplied instant. The four Unix nanosecond properties also accept exact values in object initializers and `with` expressions. These assignments use the same local-time conversion as wire metadata. Record copies carry forward the exact nanoseconds and offsets of the other timestamps.

`DateTimeOffset` accepts whole-minute offsets from −14 to +14 hours. The client uses the offset supplied by the platform's `TimeZoneInfo` data. For example, at `1905-01-02T03:04:05.123456700Z` in `Asia/Kolkata`, Go with IANA data uses `+05:21:10` and displays `08:25:15.123456700`. On Linux with .NET 10, `TimeZoneInfo` supplies `+05:22` and the client displays `08:26:05.123456700`. Both report `-2051124954876543300` Unix nanoseconds. [Timestamp verification](../../tests/Smb.Client.Tests/README.md#local-file-timestamps-on-samba)

`CreationTimeExactLocalOffset`, `LastAccessTimeExactLocalOffset`, `LastWriteTimeExactLocalOffset`, and `ChangeTimeExactLocalOffset` expose the Linux local UTC offset as a nullable `TimeSpan` with second precision. `ModificationTimeExactLocalOffset` aliases the last write offset. Pair an exact offset with its signed Unix nanoseconds to compute the local clock reading. For the Kolkata example, `LastWriteTimeExactLocalOffset` returns `05:21:10`.

The client captures exact offsets on 64-bit glibc Linux. With an empty `TZ`, it reports UTC when the cached .NET local zone is UTC. With `TZ` unset, it uses glibc's system zone when `/etc/localtime` matches the installed zoneinfo file and the cached .NET zone has the same rules. The client caches that file comparison for the current .NET local-zone snapshot and zoneinfo directory. A named `TZ` such as `Asia/Kolkata` must identify the cached .NET local zone and an installed zoneinfo file. The managed and libc values of `TZ` and `TZDIR` must agree. An absolute `TZDIR` can select a different zoneinfo directory. Configure the zone and data before launching the process.

The exact offset is null on other runtimes, with an absolute `TZ` file path, when the zone cannot be verified, or when libc applies a leap-second correction to the instant. Assigning a `DateTimeOffset` clears the corresponding exact local offset because the caller supplies the offset. Assigning signed Unix nanoseconds looks up the offset as for server metadata. Record copies and `UpdateFrom` carry the captured values.

Use `SetTimesAsync` with `DateTimeOffset` values or pass the signed Unix nanoseconds directly to `SetTimesUnixNanosecondsAsync`. The client truncates nanoseconds toward zero when encoding the access and modification times in SMB's 100 ns units.

Both timestamp arguments are written on every call. A nanosecond value of zero sets the Unix epoch. A default `DateTimeOffset` follows the pinned Go client's conversion of `time.Time{}` and writes FILETIME `0x00ac4663bed0ae15`. A caller updating one timestamp can supply the other from its last stat result. The request leaves the creation time, change time and file attributes fields zero.

```csharp
SmbFileStat stat = await share.StatAsync(source, cancellationToken);
await share.SetTimesUnixNanosecondsAsync(destination, stat.LastAccessTimeUnixNanoseconds,
    stat.LastWriteTimeUnixNanoseconds, cancellationToken);
```
