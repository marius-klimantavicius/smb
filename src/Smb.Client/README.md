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

A token passed when dialing or mounting applies to that operation. Call `WithContext` to attach a token to later operations on the returned session or share view. An operation can also take its own cancellation token. Cleanup closes handles opened by convenience operations after cancellation. Disposing an open file also releases its handle when the share view's token has been canceled. .NET cancellation tokens use the same signal for explicit cancellation and for `CancellationTokenSource.CancelAfter`.

## Reference API

| go-smb2 v1.1.0 | .NET |
| --- | --- |
| `Dialer.Dial`, `DialContext`, `Negotiator` | `Dialer.DialAsync`, `ConnectAsync`, `Negotiator` |
| `Initiator`, `NTLMInitiator` | `IAuthenticationInitiator`, `NtlmInitiator` in Smb.Authentication |
| `Session.WithContext`, `Mount`, `ListSharenames`, `Logoff` | `SmbSession.WithContext`, `MountAsync`, `ListShareNamesAsync`, `LogoffAsync` |
| `Share.WithContext`, `Umount`, `Create`, `Open`, `OpenFile` | `SmbShare.WithContext`, `UnmountAsync`, `CreateAsync`, `OpenAsync`, `OpenFileAsync` |
| `Share.Mkdir`, `MkdirAll`, `Remove`, `RemoveAll`, `Rename` | `CreateDirectoryAsync`, `CreateDirectoryAllAsync`, `RemoveAsync`, `RemoveAllAsync`, `RenameAsync` |
| `Share.Readlink`, `Symlink`, `Lstat`, `Stat`, `Truncate`, `Chtimes`, `Chmod` | `ReadLinkAsync`, `CreateSymbolicLinkAsync`, `LstatAsync`, `StatAsync`, `TruncateAsync`, `SetTimesAsync`, `ChmodAsync` |
| `Share.ReadDir`, `ReadFile`, `WriteFile`, `Statfs`, `Glob`, `DirFS` | `ReadDirectoryAsync`, `ReadFileAsync`, `WriteFileAsync`, `StatFileSystemAsync`, `GlobAsync`, `DirFS` |
| `File.Close`, `Name`, `Read`, `ReadAt`, `Write`, `WriteAt`, `WriteString` | `SmbFile.CloseAsync`, `Name`, `ReadAsync`, `ReadAtAsync`, `WriteAsync`, `WriteAtAsync`, `WriteStringAsync` |
| `File.Readdir`, `Readdirnames`, `Seek`, `Stat`, `Statfs`, `Sync`, `Truncate`, `Chmod` | `ReadDirectoryAsync`, `ReadDirectoryNamesAsync`, `SeekAsync`, `StatAsync`, `StatFileSystemAsync`, `FlushAsync`, `TruncateAsync`, `ChmodAsync` |
| `File.ReadFrom`, `WriteTo` | `ReadFromWithResultAsync`, `WriteToWithResultAsync` return the count and error. `ReadFromAsync`, `WriteToAsync`, and `CopyToAsync` throw on failure. |
| `FileStat`, `FileFsInfo` | `SmbFileStat`, `SmbFileSystemInfo` |
| `FileStat.Sys`, `Mode`, `IsDir` | The `SmbFileStat` object itself, `Mode` and `FileAttributes`, `IsDirectory` |
| `TransportError`, `InternalError`, `InvalidResponseError`, `ResponseError`, `ContextError` | `SmbTransportException`, `SmbInternalException`, `SmbInvalidResponseException`, `SmbResponseException`, `SmbContextException` |
| `NORMALIZE_PATH`, `PathSeparator`, `IsPathSeparator`, `Match`, `ErrBadPattern` | `SmbPath.NormalizePaths`, `PathSeparator`, `IsPathSeparator`, `Match`, `SmbBadPatternException` |
| Deprecated `Client`, `RemoteFileSystem`, `RemoteFile`, `RemoteFileStat`, `MaxReadSizeLimit` | `SmbSession`, `SmbShare`, `SmbFile`, `SmbFileStat`, obsolete `SmbFile.MaxReadSizeLimit`. C# consumers can define a source alias with `using`. |

A stream read at EOF returns zero. Directory reads with a positive count return the final partial page, then throw `EndOfStreamException` when no entries remain. A zero or negative count returns all remaining entries, including an empty list at EOF. Remote access-denied and file-not-found statuses map to .NET exception types inside the corresponding `SmbPathException` or `SmbLinkException` and retain the original status as an inner `SmbResponseException`.

`SmbFile.SeekAsync` with `SeekOrigin.Begin` or `SeekOrigin.Current` uses the local file position, including after `CloseAsync` or when the share's context is canceled. These seeks honor the cancellation token passed to `SeekAsync`. `SeekOrigin.End` requires an open handle and queries the server for the file length. The synchronous `Stream.Seek` and `Stream.Position` members throw `ObjectDisposedException` after close.

`SmbCopyResult.BytesCopied` counts bytes from completed stream writes. A failed server-side copy reports `-1` and an `SmbLinkException`. On success, `SmbCopyResult.Error` is null. Argument validation and cancellation throw exceptions.

`SmbShare.ReadFileAsync` and `SmbDirectoryFileSystem.ReadFileAsync` return the file contents through EOF. If a read fails, including when canceled, `SmbPathException.PartialData` exposes the bytes from completed read windows. A read window can span several SMB READ requests. A failure discards bytes received in that window. The property is empty when no data was completed, such as when the file could not be opened.

After a completed READ returns an SMB error, the client counts the credits granted in the reply. The pinned Go client also refunds its local charge for the failed READ. Under a tight credit limit, the next EOF probe can therefore request different byte counts on the two clients.

The pinned revision and license are recorded in the repository porting plan and package notices.

`DirFS` applies file paths and glob patterns relative to its root. Globbing applies the Go pattern rules to each configured root component that participates in expansion. For example, `notes[1]` fails to match its own name, so `GlobAsync("*.txt")` returns no matches there. The pinned Go adapter can expand a bracket class or wildcard in the root to a sibling directory. The managed adapter considers only the configured root components and skips glob lookups where `..` would leave the root. As in Go, a failed lookup or open during globbing yields no matches in that directory, including when the context was already canceled. A failure while reading an open directory propagates to the caller. Path components retain the reference SMB normalization and are resolved by the remote share.

## File timestamps

`SmbFileStat` exposes `CreationTimeUnixNanoseconds`, `LastAccessTimeUnixNanoseconds`, `LastWriteTimeUnixNanoseconds`, and `ChangeTimeUnixNanoseconds`. These signed values preserve the full result of go-smb2's FILETIME conversion, including sub-tick precision after signed 64-bit wraparound. `ModificationTimeUnixNanoseconds` aliases the last write time. The `DateTimeOffset` properties truncate toward the Unix epoch to 100 ns ticks. Assigning one of those properties in a `with` expression derives its nanoseconds from the assigned instant and preserves the other timestamps.

Use `SetTimesAsync` with `DateTimeOffset` values or pass the signed Unix nanoseconds directly to `SetTimesUnixNanosecondsAsync`. The client truncates nanoseconds toward zero when encoding the access and modification times in SMB's 100 ns units.

```csharp
SmbFileStat stat = await share.StatAsync(source, cancellationToken);
await share.SetTimesUnixNanosecondsAsync(destination, stat.LastAccessTimeUnixNanoseconds,
    stat.LastWriteTimeUnixNanoseconds, cancellationToken);
```
