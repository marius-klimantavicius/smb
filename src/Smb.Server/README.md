# Smb.Server

Smb.Server hosts Direct-TCP SMB shares from an ordinary .NET application. A share provides an `IBackend`, which opens `IHandle` instances. Optional VFS interfaces enable path removal, handle metadata changes and rename, and named-pipe IOCTL processing. The server supplies an IPC$ share with an SRVSVC handler when the application leaves IPC$ unconfigured.

```csharp
using System.Net;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;

var accounts = new MemoryCredentials();
accounts.Add("WORKGROUP", username, password);

await using var server = new SmbServer(new SmbServerOptions
{
    EndPoint = new(IPAddress.Loopback, 1445),
    Shares = [new DiskShare("files", new LocalBackend(shareDirectory))],
    Authentication = NtlmServer.CreateFactory(accounts, "FILESRV")
});

await server.ListenAndServeAsync(cancellationToken);
```

Pass `KerberosAuthentication.CreateFactory(Keytab.Load(path), options)` for Kerberos service tickets. To provide another authentication mechanism, pass an `AuthenticatorFactory` that creates a new `IAuthenticator` for each SMB authentication exchange. The authenticator may return an output token for another round, or an authenticated identity and optional session key. The server requires a key when signing or encryption is required. Explicit guest authentication is available via `GuestAuthentication.CreateFactory()`. The application must choose its authentication factory.

On Windows, set `Authentication = WindowsKerberosAuthenticator.CreateFactory()` to accept Kerberos through SSPI with the service account’s credentials. The SMB session identity includes the client’s user SID and enabled group SIDs from the Windows access token.

For a runnable server and upstream example configurations, see [Smb.Host](../Smb.Host/README.md).

## SQLite-backed shares

Create a `SqliteBackend` with a database file path and pass it to `DiskShare`. One backend holds the database open exclusively. Dispose the server first, then the backend. Copy the closed database to back up or move the share.

```csharp
using var storage = new SqliteBackend("documents.db");
var share = new DiskShare("documents", storage);
```

The database stores the directory tree, original names, timestamps, DOS attributes and file content. Lookups are case-insensitive. File content uses 64 KiB chunks and unwritten ranges read as zero. Each mutation commits in a SQLite transaction. Open handles follow their entry across renames. Deletion requires all handles on the entry to be closed and directories to be empty. A new database starts with an empty root. Opening a database with an unrelated schema fails.

Windows clients can reserve space beyond the end of a file and truncate it through `FileAllocationInformation`. The SQLite backend keeps the file’s readable length separate from its reserved space. Closing the last handle releases any unused reservation. Reopening the database reclaims reservations left by an interrupted host.

## Listener configuration

Set `SmbServerOptions.Address` to a TCP listen string such as `localhost:1445`, `127.0.0.1:1445`, or `[::1]:1445`. Square brackets are required for IPv6 literals and optional for IPv4 literals and hostnames. IPv6 literals can include a numeric scope or a local interface name inside the brackets, as in `[fe80::1%eth0]:1445`. An unrecognized zone supplies scope zero. The operating system validates the resulting address when it binds.

An empty host or an unspecified IP literal (`0.0.0.0` or `::`) requests a wildcard listener. Wildcard strings select dual-stack IPv6 when IPv6 is available and IPv4 otherwise. An empty port or zero requests an ephemeral port. The empty string also requests a wildcard listener on an ephemeral port. With a nonempty address, include the colon even when the port is empty. Hostnames resolve to one address, with IPv4 preferred when present. The resolver rejects wildcard results from DNS and legacy IPv4 spellings of zero.

The port can be a decimal number from 0 through 65535. A leading plus sign and leading zeros are accepted. For Go compatibility, `-0` and a bare sign also select an ephemeral port. Linux accepts leading ASCII whitespace before an in-range numeric port, matching the usual Go resolver on Linux. Trailing whitespace and out-of-range numbers are rejected. TCP service names and aliases use the local services file (`/etc/services` on Unix and `drivers/etc/services` in the Windows system directory) plus Go's built-in TCP names such as `http` and `https`. Go can also use platform providers and resolver settings that produce different results.

A non-null `Address` takes precedence over `EndPoint`. With `Address` unset, `EndPoint` supplies the pre-resolved IP and port and defaults to wildcard port 445. `ListenAndServeAsync` resolves the string on every start, including after `Shutdown`. Invalid syntax and unknown services fault the serving task with `FormatException`. DNS and socket binding failures also surface to the caller. `LocalEndPoint` becomes available after binding and contains the actual port. For a pre-resolved `EndPoint`, binding completes before `ListenAndServeAsync` returns its task. For a hostname or service name, use the listening log callback to observe when the endpoint is ready. Cancellation or shutdown can stop startup while resolution is pending. If the token is already canceled at startup, the server still resolves and binds. It reports any startup error or logs the bound endpoint and closes it before completing successfully.

## Server logging

With both logging options unset, a successful bind writes `yyyy/MM/dd HH:mm:ss INFO smb server listening addr=<bound endpoint>` to standard error, using local time. This is the only default record during a normal start, client disconnect, and stop.

Set `SmbServerOptions.Logger` to a `System.Diagnostics.TraceSource` to select structured `SmbServerLogEvent` records via `TraceListener.TraceData` in place of the default console output. Use `SourceLevels.Information` for the listening event, `SourceLevels.Verbose` to include frame I/O, malformed headers, signing, and encryption diagnostics, or `SourceLevels.Off` for silence. The application controls the trace source, its listeners, and their lifetime. The `Log` string callback also replaces the default console output when used on its own. When both options are set, the callback and trace source each receive their existing events.

| Event ID | Level | Message | Payload property |
| --- | --- | --- | --- |
| 1 | Information | `smb server listening` | `Address` |
| 2 | Verbose | `read error` | `Error` |
| 3 | Verbose | `write error` | `Error` |
| 4 | Verbose | `write async error` | `Error` |
| 5 | Verbose | `bad header in compound` | `Error` |
| 6 | Verbose | `decrypt error` | `Error` |
| 7 | Verbose | `plaintext on encrypted session, dropping` | — |
| 8 | Verbose | `sign response failed` | `Error` |
| 9 | Verbose | `seal: new ccm` | `Error` |
| 10 | Verbose | `seal response` | `Error` |

## Behavior inherited from the pinned server

- The default negotiated ceiling is SMB 3.0.2. The server recognizes SMB 2.0.2, 2.1, 3.0, 3.0.2, and 3.1.1 offers. Signed and encrypted sessions use the upstream SMB 3.0 AES-CMAC and AES-CCM derivations. Negotiation of an older or newer dialect does not imply interoperability with its dialect-specific signing or encryption.
- Share lookup is case-sensitive. A share backed by `PipeBackend`, including the default IPC$, advertises the pipe share type.
- Local metadata applies access and modification times.
- Directory change notification polls immediate entries for file names, directory names, file sizes, and last-write times. It returns SMB2 CHANGE_NOTIFY responses with aligned FILE_NOTIFY_INFORMATION records.
- The network-interface query returns an empty payload. COPYCHUNK dispatch, DFS, lease negotiation, multichannel, and persistent handles are outside the pinned server's implemented commands.

## Byte-range locks

SMB LOCK, READ and WRITE share byte-range state across opens of the same file within one registered share. Each lock belongs to the open that acquired it. CLOSE, tree disconnect, LOGOFF and connection teardown release the ranges of the opens they retire. Failed acquisitions roll back their batch. Unlocks proceed in order and keep completed removals if a later element fails. Contended acquisitions return immediately, including requests without the fail-immediately flag. [SMB2 lock processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/670c7eda-e683-4923-9477-414303959613) · [SMB2 unlock processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/79eb3c91-563b-4d48-a51c-0974f9d144f8)

The local backend uses the identity of the opened file when the filesystem supplies one and falls back to the resolved path. The in-memory host backend uses its file node. Other backends use the SMB path supplied at open time, so aliases and renames can have separate range state. These are in-process locks on one share registration. Direct filesystem I/O, other share registrations and other server processes have independent access.

## VFS timestamps

`ISetInfoer` receives each positive SMB FILETIME in the corresponding `SetInfoRequest` property ending in `Timestamp`. These `FiletimeTimestamp` values use signed Unix seconds and retain all 100 ns ticks, including dates before 1970. The `DateTimeOffset?` properties expose the same instant when representable and return `null` for out-of-range values. Zero and the signed control values `-1` and `-2` leave both properties unset for the current update. Direct VFS callers can continue to set the `DateTimeOffset?` properties. Assigning one of those properties clears the corresponding exact timestamp.

Backends can return exact values in the optional `FileInfo` properties ending in `Timestamp`. The server uses those values when encoding SMB metadata and falls back to the positional `DateTimeOffset` properties. It emits zero for timestamps outside the FILETIME range. The host memory backend keeps the full last-write timestamp for all four metadata fields. Local `Stat` and directory listings project the modification time into the exact creation, last access, and last write properties. Local handle and directory metadata expose the system’s local offset for the modification instant. The exact timestamp fields preserve the filesystem’s native precision when available. Pipe metadata and the memory example also use local time for timestamps generated on open or write. On 64-bit Linux and macOS the local backend writes native seconds and nanoseconds, subject to filesystem range and precision. When a timestamp update supplies only creation or access time through `DateTimeOffset?`, the backend preserves the filesystem's full modification time when available. Windows rounds sub-tick updates toward the Unix epoch at 100 ns resolution and applies timestamp updates to both files and directories. The local backend's `DateTimeOffset` metadata and SMB responses have 100 ns resolution.

## Compatibility decisions

For built-in local disk shares on Unix, the server converts SMB backslash separators to slashes before opening or renaming an entry. Delete on close uses the same translated path as the open. The conversion preserves each Unicode component as received. Direct `LocalBackend` calls on Unix use slash-separated paths and can address names containing literal backslashes. Custom backends and named pipes receive the original SMB path. On Windows the local backend handles both separators.

The default SRVSVC pipe returns a bind acknowledgment with the named-pipe endpoint and a level-one NDR32 share list in registration order. The built-in `IPC$` entry has type `STYPE_IPC | STYPE_SPECIAL`, registered pipe shares have type `STYPE_IPC`, and disk shares have type `STYPE_DISKTREE`. Names and remarks use UTF-16LE code-unit counts, including the terminating NUL. The pinned Go reply declares an empty list before appending its records. [SRVSVC fixtures and pin comparison](../../tests/Smb.Server.Vfs.Tests/Reference/README.md#srvsvc-share-capture)

Exclusive local directory CREATE uses the operating system's atomic create operation. A new directory returns `FILE_CREATED`. An occupied file or directory name returns `STATUS_OBJECT_NAME_COLLISION`. A directory query continues from the same open handle until its scan is exhausted. Restart and reopen start a fresh scan, and `SMB2_RETURN_SINGLE_ENTRY` limits a page to one record. The response stays within the requested byte limit. `STATUS_BUFFER_TOO_SMALL` leaves the next entry pending for a retry. In compounds the directory buffer offset is relative to its command's SMB2 header. [Authenticated replay and pinned Go differences](../../tests/Smb.Server.Tests/Reference/README.md#directory-pages-and-compound-query-offsets) · [MS-SMB2 directory request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/29dfcc9b-3aec-406b-abb5-0b4fe96712e2)

FLUSH validates the open handle and calls its `Flush` method. Writable local files flush to disk. Custom handles can override the default no-op method.

The server requires an explicit authentication factory and never derives signing or encryption keys from an empty secret. Binding an existing session is unsupported. Sessions are connection-local and encrypted related commands must belong to the transform's session. Shutdown closes the listener while established connections continue. Cancel the listening token or dispose the server to stop and clean up established connections. The server rejects relative offsets that reach outside the current compound command. Reads, writes, and responses are bounded by negotiated I/O sizes or Direct-TCP frame sizes, and each connection has capped pending sessions and notifications. Encryption-required configurations reject pre-SMB 3.0 negotiation. Related operations inherit session and tree IDs, and signed compounds are verified on the original command bytes. In an encrypted session, pending or unsolicited responses use the same encryption as synchronous responses.

The server grants uncached opens (`SMB2_OPLOCK_LEVEL_NONE`). [Locking and oplock workflows](../../tests/Smb.Server.Tests/Reference/README.md#locking-and-oplocks)

The local share can open existing files and directories through a relative symbolic link within the same share. The link uses a single hop through ordinary path components. As in the pinned Go backend, a listing reports the link entry and an open handle reports the target's metadata. Absolute targets, link chains, junctions and other reparse points are rejected on open and omitted from listings. The configured root and its ancestors must be ordinary paths. Renaming or removing a supported link acts on its directory entry. Removal through a directory alias resolves the contained parent before deleting the named child entry. Keep the local tree under trusted administration because filesystem changes from outside the backend are independent of its serialization. Unix uses the native atomic directory rename when replacing an empty directory. An opened directory retains its metadata identity after a move or removal. Enumeration resolves its original share path each time, including after the handle closes.

`LocalBackend` and `PipeBackend` handles implement the optional `IReadResultHandle` interface. Its `ReadWithResult` method exposes `BytesRead` and `IsEndOfFile` from the same read. A short local file read can carry data and EOF, and an idle pipe can return zero bytes while remaining open. The server calls `ReadWithResult` when available and falls back to `IHandle.Read` for other backends. An SMB READ returns available data on a short read and `STATUS_END_OF_FILE` when the count is zero.

Call `handle.ReadWithError(offset, buffer)` to get `(BytesRead, Error)` from a single read. A local file can supply both a prefix and `HandleReadExtensions.EndOfFile`. An idle open pipe returns zero with a null error. `handle.WriteWithResult(offset, buffer)` returns the write count and error. Both adapters preserve an explicit count from `HandleIoException` and pass the caller’s cancellation token to the handle.

A custom handle can throw `HandleIoException(count, cause)` to report partial progress together with a storage error. For a READ whose cause includes `EndOfStreamException`, the server returns the reported prefix, even if the backend also reports another error. A zero-byte EOF returns `STATUS_END_OF_FILE`. Other read errors discard the staged bytes. WRITE maps the error to a status even when the backend already accepted a prefix. The backend's caller can inspect `BytesTransferred` and `InnerException`.

## Loopback checks

Run the dependency-free server and VFS checks with `dotnet run --project tests/Smb.Server.Tests` and `dotnet run --project tests/Smb.Server.Vfs.Tests` from the repository root. To run the pinned Go tests against the C# endpoints, pass the pinned server checkout to `tests/Smb.Server.Tests/compare-pinned-go.sh`. The comparison uses Go 1.26.0, Python 3, temporary loopback shares, and a synthetic Kerberos keytab. The managed overlay supplies endpoint and backend seeding helpers and updates the LOCK layout and contention status. [Go test inventory](../../tests/Smb.Server.Tests/Reference/upstream-tests.md)

## Go server API mapping

The [pinned server and VFS API reference](GO-API.md) maps every public symbol in `smb/server` and `smb/vfs` to its managed entry point and records behavior differences.

| Pinned package and symbols | Managed entry points |
| --- | --- |
| `smb/auth.Identity`, `AcceptResult`, `Authenticator.Accept`, `Factory`, `ErrLogonFailed`, `AlwaysAllowFactory` | `Smb.Authentication.Identity`, `AcceptResult`, `IAuthenticator.AcceptAsync`, `AuthenticatorFactory`, `LogonFailedException` and `GuestAuthentication.CreateFactory`. |
| `smb/ntlmssp.NewServer`, `CredentialLookup`, `NTOWFv2`, `MemoryCredentials` | `NtlmServer.CreateFactory`, `ICredentialLookup.LookupNtOwfV2Async`, `NtlmServer.ComputeResponseKey`, and `MemoryCredentials.Add`, `AddKey` and `LookupNtOwfV2Async`. |
| `smb/kerberos.NewServer` and its clock skew, principal, log and PAC options | `KerberosAuthentication.CreateFactory` takes a standalone `Keytab` and `KerberosServiceOptions`. |
| `smb/signing.Signer`, `NewSigner`, `Sign`, `Verify`, `DeriveSigningKey` | Construct `SmbSigner` and call `Sign` or `Verify`. The key derivation functions are on `SmbKeyDerivation`. |
| `smb/encryption.AESCCM`, `NewAESCCM`, `Seal`, `Open`, transform size and key derivations | Construct `SmbTransformCipher` with `Aes128Ccm`. Use `Seal`, `Open`, `TransformHeaderSize`, and the server encryption and decryption functions on `SmbKeyDerivation`. |
| `smb/transport.FramedConn`, `ReadMessage`, `WriteMessage`, `Underlying`, `HeaderLen`, `MaxMessageLen` | `DirectTcpConnection` with `DirectTcpRole.Server`, `ReadMessageAsync`, `WriteMessageAsync`, `UnderlyingSocket` or `UnderlyingStream`, `HeaderLength` and `ServerMaximumMessageLength`. The 24-bit header itself represents at most 16,777,215 bytes. |
| `smb/wire` | The wire library documents packet types, constants, helpers, errors and borrowed memory. [Wire API mapping](../Smb.Wire/README.md) |

The host README lists the runnable example names and arguments. The port provides application-defined authenticators for local authentication. The upstream network relay example is excluded. [Host examples](../Smb.Host/README.md)
