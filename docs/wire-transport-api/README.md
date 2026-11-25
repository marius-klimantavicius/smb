# Phase 1 wire and transport API inventory

The inventory covers the public `smb/wire` and `smb/transport` packages at Go server commit `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. The managed baseline is the `Smb.Wire` and `Smb.Transport` source at `ad91b3c`. All 345 Go declarations and members have a recorded disposition. The standalone .NET consumer resolves the mapped names in the public assemblies and checks the numeric value and managed integer type of every mapped constant. [Pinned wire](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire) [Pinned transport](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/transport)

| Go package | Types | Fields | Methods | Functions | Constants | Variables | Aliases |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `smb/wire` | 27 | 126 | 28 | 20 | 135 | 1 | 0 |
| `smb/transport` | 1 | 0 | 3 | 1 | 2 | 1 | 0 |

## Wire models

Each field maps to a public property on the named `Smb.Wire` type. Types and members retain their Go names where the table gives no replacement. `Parse` mutates the receiver and reports parse errors through `WireFormatException`. `Append` advances an `ArrayBufferWriter<byte>` and the caller reads the result from `WrittenMemory` or `WrittenSpan`. The 16-byte signature, GUID and file-ID fields use the value type `WireId`. Variable-length byte fields use `ReadOnlyMemory<byte>` and borrow the original input where Go takes a subslice.

| Go type | Fields | Receiver methods |
| --- | --- | --- |
| `Header` | `ProtocolId` (little-endian `uint`), `StructureSize`, `CreditCharge`, `Status`, `Command`, `Credit`, `Flags`, `NextCommand`, `MessageId`, `AsyncId`, `TreeId`, `SessionId`, `Signature` | `Append`, `EncodeAt`, `Parse`, `IsResponse` (property) |
| `ErrorResponse` | `ErrorContextCount`, `ErrorData` | `Append` |
| `NegotiateContext` | `Type`, `Data` (init properties) | |
| `NegotiateRequest` | `SecurityMode`, `Capabilities`, `ClientGuid`, `Dialects`, `Contexts` (collection differences below) | `Parse` of the body |
| `NegotiateResponse` | `SecurityMode`, `DialectRevision`, `ServerGuid`, `Capabilities`, `MaxTransactSize`, `MaxReadSize`, `MaxWriteSize`, `SystemTime`, `ServerStartTime`, `SecurityBuffer`, `Contexts` | `Append` |
| `SessionSetupRequest` | `Flags`, `SecurityMode`, `Capabilities`, `PreviousSessionId`, `SecurityBuffer` | `Parse` |
| `SessionSetupResponse` | `SessionFlags`, `SecurityBuffer` | `Append` |
| `TreeConnectRequest` | `Flags`, `Path` | `Parse` |
| `TreeConnectResponse` | `ShareType`, `ShareFlags`, `Capabilities`, `MaximalAccess` | `Append` |
| `LogoffResponse` | | `Append` |
| `TreeDisconnectResponse` | | `Append` |
| `CreateRequest` | `RequestedOplockLevel`, `DesiredAccess`, `FileAttributes`, `ShareAccess`, `CreateDisposition`, `CreateOptions`, `Name` | `Parse` |
| `CreateResponse` | `OplockLevel`, `Flags`, `CreateAction`, `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime`, `AllocationSize`, `EndOfFile`, `FileAttributes`, `FileId` | `Append` |
| `CloseRequest` | `Flags`, `FileId` | `Parse` |
| `CloseResponse` | `Flags`, `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime`, `AllocationSize`, `EndOfFile`, `FileAttributes` | `Append` |
| `ReadRequest` | `Length`, `Offset`, `FileId` | `Parse` |
| `WriteRequest` | `Length`, `Offset`, `FileId`, `Data` | `Parse` |
| `QueryDirectoryRequest` | `FileInformationClass`, `Flags`, `FileIndex`, `FileId`, `FileName`, `OutputBufferLength` | `Parse` |
| `QueryInfoRequest` | `InfoType`, `FileInfoClass`, `OutputBufferLength`, `AdditionalInfo`, `Flags`, `FileId` | `Parse` |
| `SetInfoRequest` | `InfoType`, `FileInfoClass`, `Buffer`, `FileId` | `Parse` |
| `FileBasicInformation` | `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime`, `FileAttributes` | `Append`, `Parse` of the information buffer |
| `FileStandardInformation` | `AllocationSize`, `EndOfFile`, `NumberOfLinks`, `DeletePending`, `Directory` | `Append` |
| `LockElement` | `Offset`, `Length`, `Flags` | |
| `LockRequest` | `Locks`, `FileId` | `Parse` |
| `IoctlRequest` | `CtlCode`, `FileId`, `Input`, `MaxOutputResponse`, `Flags` | `Parse` |
| `FileInfo` | `Name`, `EndOfFile`, `AllocationSize`, `FileAttributes`, `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime` | |
| `NTError` → `NtStatusException` | `Status` (get-only) | `Error` → `Message` |

The session and file-operation request parsers take the full SMB message. On reused receivers, QUERY_DIRECTORY and IOCTL retain the previous `FileName` or `Input` when the corresponding length is zero. Both implementations do this.

## Wire functions and values

| Go symbols | Public managed mapping |
| --- | --- |
| `NewHeader`, `NewNTError` | `Header.Create(ushort)`, `new NtStatusException(uint)` |
| `ReadResponseAppend`, `ReadResponseAlloc`, `ReadResponseData`, `ReadResponseSetCount` | Same names on `WireResponses`. The managed reservation commits the actual payload length in `ReadResponseSetCount`. |
| `WriteResponseAppend`, `QueryInfoResponseAppend`, `SetInfoResponseAppend`, `FlushResponseAppend`, `FileAllInformationAppend`, `LockResponseAppend`, `IoctlResponseAppend` | Same names on `WireResponses`. |
| `UTF16FromBytes`, `UTF16ToBytes`, `AppendFileDirInfo`, `AppendFileIdBothDirInfo`, `SetNextEntryOffset` | On `FileSystemInformation`, with `Utf16` casing. Directory appenders return the entry offset in the writer. `SetNextEntryOffset` accepts the writer or a writable span. |
| `TimeToFiletime`, `FiletimeToTime` | On `Filetime`. Encode either `DateTimeOffset` or `FiletimeTimestamp`. Decode to `FiletimeTimestamp`, with `TryToDateTimeOffset` for values in the .NET calendar. |
| `SMB2ProtocolId` | `WireConstants.SMB2ProtocolId` exposes the standard bytes as a read-only span. |
| All constants in `constants.go` (48), `fileops.go` (46), `fscc.go` (4), `negotiate.go` (7), `session.go` (3) and `status.go` (27) | The identical name on `WireConstants`. Typed `uint8`, `uint16` and `uint32` map to `byte`, `ushort` and `uint`. Untyped integer constants map to `int`. The generated inventory lists each name, source position and value. |

## Transport

| Go symbol | Public managed mapping |
| --- | --- |
| `HeaderLen`, `MaxMessageLen` | `DirectTcpConnection.HeaderLength` (4), `DirectTcpConnection.ServerMaximumMessageLength` (16 MiB). `MaximumWirePayloadLength` gives the 24-bit representable limit of 16,777,215 bytes. |
| `FramedConn`, `NewFramedConn` | `DirectTcpConnection` constructed with `DirectTcpRole.Server`. Public overloads take `Stream`, `Socket`, `IDuplexPipe`, or a reader and writer pair. |
| `FramedConn.ReadMessage` | `ReadMessageAsync`. Access the `DirectTcpFrame.Payload` sequence and dispose the frame before the next read. Go reuses its returned slice and reports clean end of input as wrapped `io.EOF`. C# returns `null` at a clean end. |
| `FramedConn.WriteMessage` | `WriteMessageAsync` with memory or a sequence. Both accept ordinary nonempty frames and reject empty server writes. C# returns the byte count including the four-byte prefix. |
| `FramedConn.Underlying` | `UnderlyingStream` for stream construction. Socket construction exposes the socket and its network stream through `UnderlyingSocket` and `UnderlyingStream`. Pipe construction leaves both properties null. Use `leaveOpen: true` to retain ownership, as with Go's wrapper. |
| `ErrFrameTooLarge` | Missing public error identity for `errors.Is`-style classification. The managed write size check throws `ArgumentOutOfRangeException` for `payload`, with the size in `ActualValue`. |

## Ordinary-use differences and priority

- **Highest-priority implementation candidate.** Let callers supply or replace `NegotiateRequest.Dialects` and `Contexts` through public API. The pinned Go probe parses a valid SMB 3.1.1 body, replaces both collections and edits the context salt through its public data slice. A managed consumer can edit existing dialect elements and make detached context copies. The dialect collection has a private setter, the contexts property exposes a read-only list, and each context's type and data are init-only. Supporting caller-supplied collections would enable constructing and editing the request model while preserving borrowing for parsed data.
- Go's `ReadResponseAlloc` makes the reserved bytes part of the returned slice immediately. The managed writer exposes only the existing prefix through `WrittenCount` until commit. The pinned example reserves eight bytes and commits three, yielding identical final packet bytes through both managed READ APIs.
- Both `NTError.Error()` and `NtStatusException.Message` format the current value of the writable `Status` field or property. The consumer verifies the same exception before and after changing its status. Go also exposes `SMB2ProtocolId` as a writable package variable used by header creation, parsing, and encoding. The managed API fixes the ID to the standard SMB2 bytes.
- The chained directory encoders produced the same entry offsets and exact bytes, including the last entry's zero offset. The filename converters matched for a name with CJK characters and an emoji, including the pinned truncation of the supplementary scalar. The pre-Unix FILETIME example preserves the pinned unsigned decode result in `FiletimeTimestamp` and round-trips its original value. This decoded timestamp exceeds the `DateTimeOffset` calendar.
- The Go and managed consumers read the same coalesced READ and ECHO frames and wrote the same framed ECHO bytes. The exhausted stream demonstrated the clean EOF difference above. The managed stream overload returned the caller's stream and kept it open with `leaveOpen: true`.

## Regenerate

Run in Bash from the managed repository root with .NET 10 and set `upstream` to a Git checkout containing the pinned commit. The inventory reads Git objects directly. The oracle imports packages from an archive of the same commit. The managed probe builds in a separate console project with public project references.

```sh
set -e
set -o pipefail
repo=$PWD
upstream=/path/to/go-smb-server
audit="$repo/docs/wire-transport-api"
scratch=$(mktemp -d)
revision=d07dc723a2926177b4bc20c806d95cb2c3b1c70a

GOTOOLCHAIN=go1.26.0 go run "$audit/inventory.go" "$upstream" > "$scratch/go-api.tsv"
mkdir "$scratch/go"
git --no-replace-objects -C "$upstream" archive "$revision" | tar -x -C "$scratch/go"
(cd "$scratch/go" && GOTOOLCHAIN=go1.26.0 go run -mod=readonly "$audit/oracle.go") > "$scratch/examples.tsv"

dotnet new console --output "$scratch/managed" --framework net10.0 --no-restore
cp "$audit/probe.cs.txt" "$scratch/managed/Program.cs"
dotnet add "$scratch/managed" reference "$repo/src/Smb.Wire/Smb.Wire.csproj" "$repo/src/Smb.Transport/Smb.Transport.csproj"
dotnet run --project "$scratch/managed" --configuration Release -- \
  "$scratch/go-api.tsv" "$scratch/examples.tsv" "$scratch/mapped-api.tsv"
```

`mapped-api.tsv` appends the concrete managed target or missing-symbol disposition to each source row. The probe ran with Go 1.26.0 and .NET SDK 10.0.114 on Linux.
