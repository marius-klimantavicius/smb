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

For a runnable server and upstream example configurations, see [Smb.Host](../Smb.Host/README.md).

## Behavior inherited from the pinned server

- The default negotiated ceiling is SMB 3.0.2. The server recognizes SMB 2.0.2, 2.1, 3.0, 3.0.2, and 3.1.1 offers. Signed and encrypted sessions use the upstream SMB 3.0 AES-CMAC and AES-CCM derivations. Negotiation of an older or newer dialect does not imply interoperability with its dialect-specific signing or encryption.
- Share lookup is case-sensitive and IPC$ uses the upstream disk share type. SRVSVC implements bind and share enumeration responses. Some native clients return no share names while still allowing direct mounts.
- LocalBackend preserves slash-separated Go paths on Unix, where a backslash is an ordinary filename character. On Windows both path separators resolve within the configured share. Directory CREATE can create a directory and then return a collision. FLUSH returns success without invoking the backend. Directory queries use the upstream single completed enumeration per scan. Local metadata applies access and modification times.
- Byte-range locks and oplocks are tree-local. Directory change notification polls names and sizes and returns the upstream async response format. Recursive watches and filters for changes beyond names and sizes are outside this implementation.
- The network-interface query returns an empty payload. COPYCHUNK dispatch, DFS, lease negotiation, multichannel, and persistent handles are outside the pinned server's implemented commands.

## Compatibility decisions

The server requires an explicit authentication factory and never derives signing or encryption keys from an empty secret. Binding an existing session is unsupported. Sessions are connection-local and encrypted related commands must belong to the transform's session. Shutdown closes the listener while established connections continue. Cancel the listening token or dispose the server to stop and clean up established connections. The server rejects relative offsets that reach outside the current compound command. Reads, writes, and responses are bounded by negotiated I/O sizes or Direct-TCP frame sizes, and each connection has capped pending sessions and notifications. Encryption-required configurations reject pre-SMB 3.0 negotiation. Related operations inherit session and tree IDs, and signed compounds are verified on the original command bytes. In an encrypted session, pending or unsolicited responses use the same encryption as synchronous responses.

The local share rejects links and reparse points in path resolution, excludes them from enumeration, and denies deleting or renaming the share root. Use a share directory controlled by trusted local processes. Unix uses the native atomic directory rename when replacing an empty directory. An opened directory retains its metadata identity even after external removal or rename, while enumeration still follows the original path per the pinned server.

## Loopback checks

Run the dependency-free server and VFS checks with `dotnet run --project tests/Smb.Server.Tests` and `dotnet run --project tests/Smb.Server.Vfs.Tests` from the repository root. To run the pinned Go tests against the C# endpoints, pass the pinned server checkout to `tests/Smb.Server.Tests/compare-pinned-go.sh`. The comparison uses Go 1.26.0, Python 3, temporary loopback shares, and a synthetic Kerberos keytab. It preserves the upstream packet sequences and assertions and overlays endpoint and backend seeding helpers.
