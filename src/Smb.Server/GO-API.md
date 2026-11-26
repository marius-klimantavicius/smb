# Pinned Go server and VFS API

The public production API at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` contains 89 symbols across these two packages. The counts include package functions, constants, types, exported struct fields, and methods of exported interfaces and concrete types. Both packages have zero exported variables. [Porting plan](../../PORTING-PLAN.md)

| Go package | Functions | Constants | Types | Fields | Interface methods | Receiver methods | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `smb/server` | 8 | 10 | 2 | 0 | 0 | 2 | 22 |
| `smb/vfs` | 4 | 6 | 16 | 19 | 14 | 8 | 67 |

The review starting at managed revision `151cda4` resolved all 89 mappings against the public managed assemblies and verified the values and integer types of all 16 constants. On Linux x64 and ext4, Go 1.26.0 and .NET SDK 10.0.114 passed the local VFS reference cases, the managed Release suites, and the pinned Go replay with disk and memory shares, signed NTLM, encrypted NTLM, and Kerberos. The packaged wire and transport probe independently resolved its 345 mappings. [Server replay](../../tests/Smb.Server.Tests/compare-pinned-go.sh) [VFS reference tests](../../tests/Smb.Server.Vfs.Tests/Reference/README.md) [Wire and transport probe](../../docs/wire-transport-api/README.md)

## `smb/server`

The managed lifecycle and options are in `Smb.Server`. Established connections stay active after `Shutdown`. Cancel the token passed to `ListenAndServeAsync` or call `DisposeAsync` to stop and drain those connections. `LocalEndPoint` exposes the actual bound address and supports discovery when the port is zero. [Pinned server source](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/server.go) [Managed server source](SmbServer.cs)

| Go symbol | Managed entry point |
| --- | --- |
| `Server`, `New` | `SmbServer`, `new SmbServer(SmbServerOptions)`. At least one share is required and IPC$ is supplied when omitted. |
| `Option` | `SmbServerOptions`, with initialization properties in place of option callbacks. |
| `WithAddr` | `SmbServerOptions.Address` accepts a TCP listen string and takes precedence when non-null. `SmbServerOptions.EndPoint` accepts a pre-resolved `IPEndPoint` and defaults to wildcard port 445. [Listener configuration](README.md#listener-configuration) |
| `WithAuth` | `SmbServerOptions.Authentication`, an `Smb.Authentication.AuthenticatorFactory`. |
| `WithShares` | `SmbServerOptions.Shares`. The constructor copies the ordered registrations before invoking share name getters. TREE_CONNECT selects the last registration with that exact name. Case and Unicode normalization forms are significant. A caller-supplied `IPC$` takes precedence over the default pipe share. [Mounted-share replay](../../tests/Smb.Server.Tests/Reference/share_registration_test.go) |
| `WithLogger` | `SmbServerOptions.Logger`, an optional BCL `TraceSource` that receives `SmbServerLogEvent` records. The original `SmbServerOptions.Log` string callback also remains available. [Server logging](README.md#server-logging) |
| `WithMaxCredits` | `SmbServerOptions.MaximumCredits`, default 8192. |
| `WithEncryptionRequired` | `SmbServerOptions.RequireEncryption`, default `false`. |
| `WithDialect` | `SmbServerOptions.MaximumDialect`, default `WireConstants.DialectSMB302`. Both select the highest recognized offer at or below the ceiling. |
| `Server.ListenAndServe` | `SmbServer.ListenAndServeAsync(CancellationToken)`. Bind or accept failures surface as exceptions. |
| `Server.Shutdown` | `SmbServer.Shutdown()` or `SmbServer.ShutdownAsync()`. The serving task can report a closed-listener error when the listening token remains active, as in Go. |

The change filters are members of `Smb.Server.ChangeNotifyFilter` (`uint`). The separate request flag belongs to `Smb.Wire.WireConstants` (`ushort`). Both servers poll the immediate directory entries. They report additions, filter removals by the file or directory name bits, and filter size changes by the size bit. The other filter bits and the recursive watch flag are defined for request encoding. [Pinned notification source](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/changenotify.go) [Managed filter](ServerNotifications.cs) [Managed request flag](../Smb.Wire/WireConstants.cs)

| Go constant | Managed constant | Value |
| --- | --- | ---: |
| `FileNotifyChangeFileName` | `ChangeNotifyFilter.FileName` | `0x00000001` |
| `FileNotifyChangeDirName` | `ChangeNotifyFilter.DirectoryName` | `0x00000002` |
| `FileNotifyChangeAttributes` | `ChangeNotifyFilter.Attributes` | `0x00000004` |
| `FileNotifyChangeSize` | `ChangeNotifyFilter.Size` | `0x00000008` |
| `FileNotifyChangeLastWrite` | `ChangeNotifyFilter.LastWrite` | `0x00000010` |
| `FileNotifyChangeLastAccess` | `ChangeNotifyFilter.LastAccess` | `0x00000020` |
| `FileNotifyChangeCreation` | `ChangeNotifyFilter.Creation` | `0x00000040` |
| `FileNotifyChangeEA` | `ChangeNotifyFilter.ExtendedAttributes` | `0x00000080` |
| `FileNotifyChangeSecurity` | `ChangeNotifyFilter.Security` | `0x00000100` |
| `SMB2WatchTree` | `WireConstants.ChangeNotifyWatchTree` | `0x0001` |

## `smb/vfs`

Managed types in this section are in `Smb.Server.Vfs`. Go passes `context.Context` first and returns `error`. The managed operations take an optional trailing `CancellationToken` and use exceptions for errors. Directory enumeration returns `IEnumerable<FileInfo>` and may throw while advancing the iterator. [Pinned VFS source](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go) [Managed contracts](Vfs/Backend.cs)

The server looks through `InnerException` and all causes of an `AggregateException` when converting backend errors to SMB status codes. When several causes match, it gives priority to missing paths, name collisions, permission errors, closed handles, then EOF. Other backend errors return `STATUS_ACCESS_DENIED`. [Wire comparison](../../tests/Smb.Server.Tests/Reference/backend_status_test.go)

### Shares, handles, and optional operations

| Go symbols | Managed entry points and behavior |
| --- | --- |
| `Share`, `Share.Name`, `Share.Backend` | `IShare`, with `IShare.Name` and `IShare.Backend` getters. |
| `DiskShare`, `NewDiskShare`, `DiskShare.Name`, `DiskShare.Backend` | `DiskShare`, `new DiskShare(name, backend)`, and the `DiskShare.Name` and `DiskShare.Backend` properties. |
| `Backend`, `Backend.Open` | `IBackend`, `IBackend.Open(OpenOptions)`, returning `IHandle`. |
| `Handle`, `Handle.Read`, `Handle.Write`, `Handle.Close`, `Handle.Stat`, `Handle.Enumerate` | `IHandle` and its same-named methods. `Read` takes an offset and a `Span<byte>`, `Write` takes an offset and a `ReadOnlySpan<byte>`, and both return a byte count. The server uses `IReadResultHandle.ReadWithResult` on handles that implement it, including the local and pipe backends. It returns the count and EOF status together. `Stat` returns `FileInfo`, and `Enumerate` accepts a search pattern. |
| `Remover`, `Remover.Remove` | `IRemover`, `IRemover.Remove`. Delete-on-close calls this on a supporting backend. |
| `SetInfoer`, `SetInfoer.SetInfo` | `ISetInfoer`, `ISetInfoer.SetInfo(SetInfoRequest)`. Basic metadata and end-of-file updates are dispatched to supporting handles. |
| `Renamer`, `Renamer.Rename` | `IRenamer`, `IRenamer.Rename(newPath, replaceIfExists)`. SMB rename requires a supporting handle. |
| `Mkdirer`, `Mkdirer.Mkdir` | `IMkdirer`, `IMkdirer.Mkdir(path)`, callable directly. Both servers dispatch SMB directory CREATE through the backend's open method with `CreateDir` set. |
| `Copier`, `Copier.CopyChunk` | `ICopier`, `ICopier.CopyChunk(sourcePath, sourceOffset, destinationOffset, length)`, callable directly. Both servers lack `FSCTL_SRV_COPYCHUNK` dispatch. |
| `PipeProcessor`, `PipeProcessor.ProcessPipe` | `IPipeProcessor.ProcessPipeOrNull` returns a named-pipe handler’s original response array and preserves Go’s distinction between nil and an empty slice. `ProcessPipe` returns an empty array for a null reply. Both use the same callback with a copy of the caller’s input. PIPE_TRANSCEIVE requires a supporting handle. |

### Open options and metadata

| Go symbols | Managed entry points and behavior |
| --- | --- |
| `OpenOptions`, `OpenOptions.Path`, `OpenOptions.Disposition`, `OpenOptions.CreateDir`, `OpenOptions.Append` | `OpenOptions` and its same-named properties. `Disposition` holds the raw `uint` and a constructor also accepts `CreateDisposition`. |
| `DispositionSupersede`, `DispositionOpen`, `DispositionCreate`, `DispositionOpenIf`, `DispositionOverwrite`, `DispositionOverwriteIf` | `CreateDisposition.Supersede`, `.Open`, `.Create`, `.OpenIf`, `.Overwrite`, `.OverwriteIf`, with `uint` values 0 through 5 in that order. |
| `FileInfo`, `FileInfo.Name`, `FileInfo.Size`, `FileInfo.IsDir`, `FileInfo.Attributes` | `FileInfo` and its same-named string, `long`, `bool`, and `uint` properties respectively. Both servers synthesize SMB file attributes from `IsDir`. |
| `FileInfo.CreationTime`, `FileInfo.LastAccess`, `FileInfo.LastWrite`, `FileInfo.ChangeTime` | Same-named `DateTimeOffset` properties. `CreationTimestamp`, `LastAccessTimestamp`, `LastWriteTimestamp`, and `ChangeTimestamp` can supply exact values for SMB responses. Assigning a date property in a `with` expression clears its inherited exact timestamp so the edited value reaches the response. |
| `SetInfoRequest`, `SetInfoRequest.CreationTime`, `SetInfoRequest.LastAccessTime`, `SetInfoRequest.LastWriteTime`, `SetInfoRequest.ChangeTime` | `SetInfoRequest` and its same-named `DateTimeOffset?` properties. The corresponding `CreationTimestamp`, `LastAccessTimestamp`, `LastWriteTimestamp`, and `ChangeTimestamp` properties preserve exact SMB timestamps, including values outside the `DateTimeOffset` range. |
| `SetInfoRequest.Attributes`, `SetInfoRequest.EndOfFile` | `SetInfoRequest.Attributes` (`uint?`) and `SetInfoRequest.EndOfFile` (`long?`). An unset field represents Go `nil`. |

### Built-in backends

| Go symbols | Managed entry points and behavior |
| --- | --- |
| `LocalBackend`, `NewLocalBackend`, `LocalBackend.Root` | `LocalBackend`, `new LocalBackend(root)`, and the writable `LocalBackend.Root` property. Assigning a root directs subsequent opens, removals, directory creation, and same-file copies to that root. Existing handles retain their original file and enumeration paths. |
| `LocalBackend.Open` | `LocalBackend.Open(OpenOptions)`. The returned `IHandle` supports `ISetInfoer` and `IRenamer`. The local backend uses the pinned disposition rules, including an existing-file open for ordinary `OpenIf`, writable creation or truncation for `Overwrite` and `OverwriteIf`. On Unix, `Create` and `Supersede` return read-only handles even when the creation umask prevents a subsequent open. On Windows, Go also requests write access for these two dispositions. [CREATE wire comparison](../../tests/Smb.Server.Tests/Reference/README.md#regular-file-create-dispositions) |
| `LocalBackend.Remove`, `LocalBackend.Mkdir` | `LocalBackend.Remove(path)` and `LocalBackend.Mkdir(path)`. These perform recursive removal and creation within the share. Each new Unix directory receives mode `0755` subject to the process umask. |
| `LocalBackend.CopyChunk` | `LocalBackend.CopyChunk(sourcePath, sourceOffset, destinationOffset, length)`. The two offsets refer to the same file. An incomplete source read copies the available bytes before reporting EOF (`EndOfStreamException`). |
| `PipeHandler` | `PipeHandler(byte[] rpcData)` returns `byte[]?`. A null response becomes an empty read or transceive result. Concurrent reads on one handle can invoke the handler concurrently. When a read callback returns to an open handle, its response replaces any unread bytes from an earlier response. If `Close` finishes during the callback, the active read returns the bytes that fit its buffer with `IsEndOfFile` false, including when the buffer is empty. The closed handle discards the rest of the response. |
| `PipeBackend`, `NewPipeBackend`, `PipeBackend.Register` | `PipeBackend`, `new PipeBackend()`, and `PipeBackend.Register(name, handler)`. Registering a name again replaces its handler. |
| `PipeBackend.Open` | `PipeBackend.Open(OpenOptions)`. Lookup is case-sensitive after trimming the optional leading backslash and `PIPE\` prefix. A missing pipe raises `IOException` with the stripped pipe name quoted in Go format, including escaped backslashes, quotes and control characters. The returned `IHandle` supports `IPipeProcessor`. |
| `SrvsvcHandler` | `Srvsvc.CreateHandler(IReadOnlyList<(string Name, string Remark)>? shares)`. A null list is empty. The handler reads current entries up to the count at creation, so edits to existing entries are visible and appends beyond that count are excluded. It replies to RPC bind and level-one share enumeration, and returns an RPC fault for other requests. |

The Go `localHandle` and `pipeHandle` declare 13 methods that implement the public contracts above. The managed versions are also reached through those contracts. Local `Stat` and `Enumerate` report last modification as creation, access, and write time, the current time as change time, and zero attributes. Local `SetInfo` handles truncation, access and write timestamps, and the upstream `0x02` attribute trigger for read-only permissions. A creation-time request enters that timestamp path, which writes access and modification times only. Pipe handles expose buffered WRITE/READ, open-time metadata via `Stat`, and an empty enumeration. [Local backend](Vfs/LocalBackend.cs) [Pipe backend](Vfs/PipeBackend.cs) [SRVSVC](Vfs/Srvsvc.cs)

On Unix, renaming an open file or directory onto a distinct existing directory returns `STATUS_OBJECT_NAME_COLLISION`, even when the target is empty and the caller requests replacement. With replacement enabled, a missing source takes precedence. An exact same-name rename of a directory also reports a collision. Two different spellings that identify the same directory can proceed on a case-insensitive filesystem when the backend can verify the device and inode. [SET_INFO replay](../../tests/Smb.Server.Tests/Reference/rename_open_test.go)

A native Linux 6.8 ext4 casefold check opened `item` and sent three SET_INFO requests on the same directory handle. Both servers reported a collision for `item` with replacement enabled and for `Item` with replacement disabled. Both accepted `Item` with replacement enabled. Directory enumeration still returned one entry spelled `item`, with the original inode and marker file contents.

A VFS that receives UTF-8 filename bytes can return `info.WithUtf8Name(bytes)` from `Enumerate`. The resulting record owns its input. `Name` supplies display text and `GetUtf8NameBytes()` returns a copy of the original bytes. Assigning `Name` on a record copy replaces both representations. QUERY_DIRECTORY uses the original byte length for its output budget, and CHANGE_NOTIFY compares the original names even when they produce the same display text. [Directory replay](../../tests/Smb.Server.Tests/Reference/backend_status_test.go) · [Notification replay](../../tests/Smb.Server.Tests/Reference/change_notify_batches_test.go)

On Linux filesystems with `statx`, the local backend also preserves the bytes of on-disk names during enumeration. For example, an invalid byte and the literal Unicode replacement character can give two entries the same SMB display name. Both entries appear in their original byte order, each with its own file size. [Linux disk listing replay](../../tests/Smb.Server.Tests/Reference/directory_names_linux_test.go)

## Managed API and behavior differences

- The pinned Go SRVSVC handler keeps the slice's original length and backing array. Managed arrays and array segments preserve that view. The public `IReadOnlyList<T>` API exposes only the current indexed entries of a mutable list. Retaining the previous backing array after reallocation would require access beyond that API. The managed handler sees replacements within the captured range after a `List<T>` grows, including through `AsReadOnly()`. If the list shrinks, the handler uses the entries still accessible by index. [Pinned handler](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/pipe.go#L154-L157) [Managed handler](Vfs/Srvsvc.cs) [Comparison fixtures](../../tests/Smb.Server.Vfs.Tests/Reference/README.md#srvsvc-share-capture)
- `Address` follows the TCP listen syntax used by `WithAddr`. Named services use the local services file and a built-in list. Platform providers and resolver quirks can give different results. Linux accepts leading ASCII whitespace on in-range numeric ports, matching Go on the tested default resolver. Legacy wildcard spellings such as `0` and wildcard results from DNS are rejected. `ListenAndServeAsync` rejects a concurrent start on the same server instance. [Listener configuration](README.md#listener-configuration)
- With both managed logging options unset, the server mirrors the standard configuration of Go's `slog.Default()` and writes one timestamped INFO line to stderr with the actual bound endpoint. An explicit `TraceSource` maps Go's Info and Debug events in `server.go` and `encryption_handlers.go` to Information and Verbose. The `addr` and `err` attributes map to `Address` and `Error`. Exception types and text can vary with the runtime and platform. The legacy callback retains its original messages, including the host's startup line. [Pinned server source](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/server.go) [Pinned encryption handlers](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/encryption_handlers.go) [Server logging](README.md#server-logging)
- The managed server creates its CCM ciphers during session setup, so it reports an outgoing cipher initialization failure there. Go initializes its outgoing cipher on the first response that needs sealing. A managed response signing or sealing failure closes the connection. Go continues building the response after a signing error and can send the original response after a sealing error. [Session setup](ServerCommands.cs) [Managed response handling](ServerConnection.cs)
- `Authentication` requires an explicit factory, with `GuestAuthentication.CreateFactory()` available for an intended guest share. Encryption-required mode rejects negotiation below SMB 3.0. The managed credit grant clamps at zero when `MaximumCredits` is below the current balance, avoiding unsigned wraparound. [Server options](SmbServer.cs) [Negotiation](ServerCommands.cs) [Credits](ServerConnection.cs)
- Construction and assignment of `LocalBackend.Root` normalize the path to an absolute path and reject symbolic links and other reparse points in the root or its ancestors. A failed assignment leaves the previous root in effect. Handle operations continue to apply share containment using the root captured when the handle was opened. [Share containment and metadata](README.md#compatibility-decisions)
- `IHandle.Read` returns the byte count. Through `IReadResultHandle`, a local handle reports EOF for a nonempty request that reaches the end before filling its buffer. A pipe read that starts after `Close` returns zero bytes and EOF for any buffer length. Reads on an open pipe can return a short or empty result with `IsEndOfFile` false. Other managed read failures use exceptions. `FileInfo` can carry exact timestamps alongside its 100 ns `DateTimeOffset` fields. Local `Stat` and directory listings project the modification time into `CreationTimestamp`, `LastAccessTimestamp`, and `LastWriteTimestamp`. [Local handle implementation](Vfs/LocalBackend.cs) [Pipe handle implementation](Vfs/PipeBackend.cs) [Timestamp mapping](README.md#vfs-timestamps)
- Local handles support path-based rename, timestamp and attribute updates, and enumeration after `Close`, subject to the existing share path and link checks. After close, timestamp updates use the current time for omitted access and write values. Empty reads and ordinary writes at valid offsets return zero. Nonempty positional I/O at valid offsets, stat, truncation, and a second close report disposal. Append handles reject positional writes even for an empty buffer. A metadata request containing `EndOfFile` checks disposal before applying its other fields. [Closed-handle comparison](../../docs/ordinary-smb-api-behavior.md#closed-local-handles)

The Go `changeNotifyRequest` type is internal to the CHANGE_NOTIFY path, including its `Parse` method and its `Flags`, `OutputBufferLength`, `FileId`, and `CompletionFilter` fields. [Pinned request decoder](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/changenotify.go)
