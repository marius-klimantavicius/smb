# Phase 1 wire and transport API inventory

The inventory covers the public `smb/wire` and `smb/transport` packages at Go server commit `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. All 345 Go declarations and members map to `Smb.Wire` or `Smb.Transport`. The standalone .NET consumer resolves the names in the public assemblies and checks the numeric value and managed integer type of every mapped constant. [Pinned wire](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire) [Pinned transport](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/transport)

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
| `NegotiateRequest` | `SecurityMode`, `Capabilities`, `ClientGuid`, `Dialects`, `Contexts` (collection differences below) | `Parse` of the body, `ParseWithDialectView` for a writable dialect slice, or `ParseWithContextDataViews` for writable payload slices in a caller-owned body |
| `NegotiateResponse` | `SecurityMode`, `DialectRevision`, `ServerGuid`, `Capabilities`, `MaxTransactSize`, `MaxReadSize`, `MaxWriteSize`, `SystemTime`, `ServerStartTime`, `SecurityBuffer`, `Contexts` | `Append` |
| `SessionSetupRequest` | `Flags`, `SecurityMode`, `Capabilities`, `PreviousSessionId`, `SecurityBuffer` | `Parse` or `ParseWithSecurityBufferView` on a caller-owned packet |
| `SessionSetupResponse` | `SessionFlags`, `SecurityBuffer` | `Append` |
| `TreeConnectRequest` | `Flags`, `Path` | `Parse` or `ParseWithPathView` on a caller-owned packet |
| `TreeConnectResponse` | `ShareType`, `ShareFlags`, `Capabilities`, `MaximalAccess` | `Append` |
| `LogoffResponse` | | `Append` |
| `TreeDisconnectResponse` | | `Append` |
| `CreateRequest` | `RequestedOplockLevel`, `DesiredAccess`, `FileAttributes`, `ShareAccess`, `CreateDisposition`, `CreateOptions`, `Name` | `Parse` or `ParseWithNameView` for a writable name in a caller-owned packet |
| `CreateResponse` | `OplockLevel`, `Flags`, `CreateAction`, `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime`, `AllocationSize`, `EndOfFile`, `FileAttributes`, `FileId` | `Append` |
| `CloseRequest` | `Flags`, `FileId` | `Parse` |
| `CloseResponse` | `Flags`, `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime`, `AllocationSize`, `EndOfFile`, `FileAttributes` | `Append` |
| `ReadRequest` | `Length`, `Offset`, `FileId` | `Parse` |
| `WriteRequest` | `Length`, `Offset`, `FileId`, `Data` | `Parse` or `ParseWithDataView` to edit the data in a caller-owned packet. The returned memory spans the declared payload and retains its original location after the request object is parsed again. |
| `QueryDirectoryRequest` | `FileInformationClass`, `Flags`, `FileIndex`, `FileId`, `FileName`, `OutputBufferLength` | `Parse` or `ParseWithFileNameView` for a writable name in a caller-owned packet |
| `QueryInfoRequest` | `InfoType`, `FileInfoClass`, `OutputBufferLength`, `AdditionalInfo`, `Flags`, `FileId` | `Parse` |
| `SetInfoRequest` | `InfoType`, `FileInfoClass`, `Buffer`, `FileId` | `Parse` or `ParseWithBufferView` to edit the information buffer in a caller-owned packet. An empty view starts at the declared offset. Earlier views keep referring to their original packets. |
| `FileBasicInformation` | `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime`, `FileAttributes` | `Append`, `Parse` of the information buffer |
| `FileStandardInformation` | `AllocationSize`, `EndOfFile`, `NumberOfLinks`, `DeletePending`, `Directory` | `Append` |
| `LockElement` | `Offset`, `Length`, `Flags` | |
| `LockRequest` | `Locks`, `FileId` | `Parse` |
| `IoctlRequest` | `CtlCode`, `FileId`, `Input`, `MaxOutputResponse`, `Flags` | `Parse` or `ParseWithInputView` to edit input in a caller-owned packet. Omitted or out-of-range input returns null and preserves `Input` on the receiver. Earlier views keep referring to their original packets. |
| `FileInfo` | `Name`, `EndOfFile`, `AllocationSize`, `FileAttributes`, `CreationTime`, `LastAccessTime`, `LastWriteTime`, `ChangeTime` | |
| `NTError` → `NtStatusException` | `Status` (read/write) | `Error` → `Message` |

The session and file-operation request parsers take the full SMB message. On reused receivers, QUERY_DIRECTORY and IOCTL retain the previous `FileName` or `Input` when the corresponding length is zero. Both implementations do this. `ParseWithFileNameView` returns null in that case. A CREATE with an empty name instead returns a zero-length view at the encoded offset. Previously returned views keep their location when either receiver parses another packet.

## Wire functions and values

| Go symbols | Public managed mapping |
| --- | --- |
| `NewHeader`, `NewNTError` | `Header.Create(ushort)`, `new NtStatusException(uint)` |
| `ReadResponseAppend`, `ReadResponseAlloc`, `ReadResponseData`, `ReadResponseSetCount` | Same names on `WireResponses`. Pass storage by `ref` for automatic growth or by value for a fixed-capacity reservation. The memory overloads expose the reservation immediately and `ReadResponseSetCount` returns the committed slice. The `ArrayBufferWriter<byte>` overloads advance the writer by the actual count at commit. |
| `WriteResponseAppend`, `QueryInfoResponseAppend`, `SetInfoResponseAppend`, `FlushResponseAppend`, `FileAllInformationAppend`, `LockResponseAppend`, `IoctlResponseAppend` | Same names on `WireResponses`. SET_INFO reserves its complete two-byte reply before writing. FLUSH, LOCK, LOGOFF and TREE_DISCONNECT likewise reserve all four bytes, so growing the writer leaves the old storage intact. |
| `UTF16FromBytes`, `UTF16ToBytes`, `AppendFileDirInfo`, `AppendFileIdBothDirInfo`, `SetNextEntryOffset` | On `FileSystemInformation`, with `Utf16` casing. Directory appenders return the entry offset in the writer. `SetNextEntryOffset` accepts the writer or a writable span. |
| `TimeToFiletime`, `FiletimeToTime` | On `Filetime`. Encode either `DateTimeOffset` or `FiletimeTimestamp`. Decode to signed Unix seconds and nanoseconds, with `TryToDateTimeOffset` for values in the .NET calendar. `TimeToRawFiletime` and `RawFiletimeToTime` reproduce the pinned Go arithmetic. |
| `SMB2ProtocolId` | `WireConstants.SMB2ProtocolId` exposes the standard bytes as a read-only span. |
| All constants in `constants.go` (48), `fileops.go` (46), `fscc.go` (4), `negotiate.go` (7), `session.go` (3) and `status.go` (27) | The identical name on `WireConstants`. Typed `uint8`, `uint16` and `uint32` map to `byte`, `ushort` and `uint`. Untyped integer constants map to `int`. The generated inventory lists each name, source position and value. |

## Transport

| Go symbol | Public managed mapping |
| --- | --- |
| `HeaderLen`, `MaxMessageLen` | `DirectTcpConnection.HeaderLength` (4), `DirectTcpConnection.ServerMaximumMessageLength` (16 MiB). `MaximumWirePayloadLength` gives the 24-bit representable limit of 16,777,215 bytes. |
| `FramedConn`, `NewFramedConn` | `DirectTcpConnection` constructed with `DirectTcpRole.Server`. Public overloads take `Stream`, `Socket`, `IDuplexPipe`, or a reader and writer pair. |
| `FramedConn.ReadMessage` | `ReadRequiredMessageAsync` returns a `DirectTcpFrame`, throws `DirectTcpEndOfStreamException` for Go's `io.EOF`, and throws `EndOfStreamException` for Go's `io.ErrUnexpectedEOF`. `ReadMessageAsync` returns `null` between frames at EOF and throws `EndOfStreamException` for a truncated frame. Use `Payload` for a borrowed sequence, `GetPayloadMemory()` for contiguous read-only memory and `GetWritablePayloadMemory()` for contiguous writable memory. Dispose the lease before the next read. |
| `FramedConn.WriteMessage` | `WriteMessageAsync` with memory or a sequence. Both accept ordinary nonempty frames and reject empty server writes. C# returns the byte count including the four-byte prefix. |
| `FramedConn.Underlying` | `UnderlyingStream` for stream construction. Socket construction exposes the socket and its network stream through `UnderlyingSocket` and `UnderlyingStream`. Pipe construction leaves both properties null. With `leaveOpen: true`, a completed frame leaves the next bytes in the supplied stream or socket, or in the caller-owned pipe. |
| `ErrFrameTooLarge` | Server writes exceeding `ServerMaximumMessageLength` throw `FrameTooLargeException`. Callers can also catch its base type `ArgumentOutOfRangeException` and read the payload size from `ActualValue`. |

For caller-owned pipes, both positions advance through the bytes copied into an incomplete frame. A canceled pipe result consumes and examines zero additional bytes. At completion, an assembled frame advances both positions to the frame boundary immediately. A borrowed frame advances them to that boundary at disposal, even if the payload has been materialized in contiguous memory. The tests record those positions, read a buffered empty frame while the writer stays open, and hand the next complete frame back to the caller's pipe on connection disposal. [Managed pipe tests](../../tests/Smb.Transport.Tests/TransportTests.cs)

An underlying read I/O error ends the current frame read and releases any assembled prefix. A subsequent call expects a new four-byte header at the stream's current position. With an error after two header bytes or after two body bytes, both pinned Go and the managed server returned the error for that part, then decoded the next complete frame. Cancellation preserves partial progress for a retry. [Stream read regression](../../tests/Smb.Transport.Tests/TransportTests.cs)

A stream can accept a prefix and then fail its write. With a three-byte body `07 08 09`, pinned Go retained `00` after a one-byte header write and `00 00 00 03 07` after a one-byte body write. Closing the connection added no bytes. The managed transport preserves the same prefixes for both stream ownership modes. The server error identifies the failed header or body and retains the underlying write exception. [Partial write regression](../../tests/Smb.Transport.Tests/TransportTests.cs)

### Caller-owned receive buffers

At the pinned go-smb2 client commit, the internal `directTCP.ReadSize()` reads and validates the four-byte header. `directTCP.Read(p)` reads exactly `len(p)` bytes into the supplied slice. The client's receive loop allocates a slice of the declared length between those calls. For a truncated body, `Read(p)` returns `-1` and `io.ErrUnexpectedEOF` and leaves the received prefix in `p`. A complete body returns its length, including zero for an empty frame. [Pinned client framer](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/transport.go#L53-L77) · [Pinned client receive loop](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L501-L519)

`DirectTcpConnection.ReadMessageIntoAsync(destination, cancellationToken)` combines those steps for a caller with writable `Memory<byte>` large enough for the declared payload. It returns the payload length, and only received payload bytes are written. A destination that is too short raises `ArgumentException` and allows a retry with a larger buffer or a lease using the same header. EOF follows the required lease read's exception rules. After a truncated body, the received prefix remains in the caller's memory. Keep the destination available to the read until it completes. After cancellation, the next read can resume with a different destination or a lease. If a supplied stream raises a temporary `TimeoutException` after delivering part of a frame, the connection also retains that prefix for the retry. The caller can reuse its original buffer as soon as the interrupted read completes. [Managed consumer](probe.cs.txt) · [Stream fixtures](../../tests/Smb.Transport.Tests/Reference/README.md)

## Caller-owned READ responses

Go passes a prefix slice to `ReadResponseAlloc`. In .NET, pass the writable storage by `ref` and give the prefix length as `start`. The storage can be a `Memory<byte>` slice, and its `Length` is the available capacity. Use `default` storage with `start` equal to zero to begin without a buffer.

```csharp
int start = WireConstants.HeaderSize;
Memory<byte> storage = new byte[start];
var header = Header.Create(WireConstants.CmdRead);
header.Flags = WireConstants.FlagServerToRedir;
header.EncodeAt(storage.Span);
Memory<byte> reservation = WireResponses.ReadResponseAlloc(ref storage, start, 8);
"abc"u8.CopyTo(WireResponses.ReadResponseData(reservation, start).Span);
Memory<byte> packet = WireResponses.ReadResponseSetCount(reservation, start, 3);
```

The reservation includes the prefix, the 16-byte READ body, and the full reserved payload. Exact-fit and spare-capacity calls reuse the supplied memory. Growth allocates a new buffer sized to the current request, copies the prefix, and updates `storage`. Go's slice allocator can reserve additional capacity. `ArrayBufferWriter<byte>` uses its own capacity growth. Earlier views of the old buffer still refer to that buffer. Keep `storage` for later reservations and use `packet` as the committed packet view.

The pinned Go oracle and the standalone NuGet consumer compare exact fit, spare capacity, empty storage, and growth with a prefix. They match the initial bytes, the writable payload length, the committed bytes, the earlier reservation view, and which backing storage received the writes. Both commit by updating the count in the READ body and returning the committed slice. Earlier views of that reservation keep their lengths and see the updated bytes. The managed `ReadResponseSetCount` accepts counts from zero through the reserved payload length and preserves the reservation when a count is invalid. The consumer also measures zero managed allocations for repeated reservations and commits once capacity is sufficient. [Pinned READ helpers](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/fileops.go#L173-L193)

The oracle compares emitted packets and the original writer memory for staged and overlapping payloads in ERROR, QUERY_INFO, READ, SESSION_SETUP and IOCTL. ERROR writes its fields before appending data. QUERY_INFO and READ reserve a zeroed header, append the data, then write their header fields. SESSION_SETUP and IOCTL reserve and zero the whole body before copying the payload. For both, a source in the newly zeroed area observes those writes when the buffer is reused. A growth allocation preserves that source in the old storage. [Go oracle](oracle.go) · [Managed consumer](probe.cs.txt)

## Ordinary-use differences and priority

- For SMB 3.0.2 and 3.1.1, the NEGOTIATE response encoder matched pinned Go when the security buffer and two context payloads occupied the destination's unwritten storage. The package comparison checks the full response and the original backing bytes with exact capacity, spare capacity and one byte too little. On Linux x64, encoding 256 SMB 3.1.1 responses with a preallocated writer and two contexts in a list allocated 28,672 bytes at `1935eee`. Indexed context access reduced the same measurement to zero.
- The pinned Go probe and the public managed consumer parse a valid SMB 3.1.1 request, replace the ordered dialect and context collections, and observe a salt edit through the context's data. In C#, construct each context with its type and borrowed payload. For parsed payloads, call `ParseWithContextDataViews` with the writable request body. It returns one `Memory<byte>` per context in wire order. Each slice is bounded to the declared payload length, and edits are visible through `Contexts[i].Data` and the caller's packet. Retained slices stay with their original packet when the receiver parses another body. The probes compare the full backing buffers after in-place and retained edits. They also compare an empty payload, a request with no contexts, and a truncated payload. [Pinned NEGOTIATE parser](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/negotiate.go#L74-L90) · [Go oracle](oracle.go) · [Managed consumer](probe.cs.txt)
- The same probes verify context and dialect array segments with nonzero offsets. With `SetDialectStorage(segment, count)` or `SetContextStorage(segment, count)`, the count is the initial length and the segment supplies the capacity. A parse that outgrows that capacity fills the old segment before it detaches. The consumer checks retained views and guard entries on both sides of each segment against pinned Go. Parser-owned context views keep their lengths through shorter and empty offers. They share edits to entries while the storage fits. Growth fills the old storage before detaching, including at the Go 1.26 capacity boundary exercised by 18, 35 and 36 contexts after a caller supplies 17 slots. An explicitly supplied mutable list still sees count changes in all aliases. Other read-only collection inputs are replaced when parsed.
- `NegotiateRequest.ParseWithDialectView` returns writable memory over the parser's dialect storage. The public consumer compares edits through retained views after a shorter offer, an empty offer and an offer that outgrows the caller's buffer. The exact-length `Dialects` array is a copy when its length is shorter than the backing storage. The `Contexts` property exposes `IReadOnlyList<NegotiateContext>`. A caller can replace entries through an array or writable list it supplied. [Go oracle](oracle.go) · [Managed consumer](probe.cs.txt)
- Go's parsed byte slices are writable and can extend to the remaining capacity of their input. Managed byte field properties expose read-only memory bounded to each field. The opt-in writable views have the same bounds. The managed API represents absent and empty fields as zero-length memory and absent and empty offers as empty collections. A NEGOTIATE context with empty data yields a zero-length writable slice at its payload offset. A request with no contexts yields an empty list. To change a `WireId` in a managed model, assign the edited value back to its property.
- Both `NTError.Error()` and `NtStatusException.Message` format the current value of the writable `Status` field or property. The consumer verifies the same exception before and after changing its status. Go also exposes `SMB2ProtocolId` as a writable package variable used by header creation, parsing, and encoding. The managed API fixes the ID to the standard SMB2 bytes.
- The chained directory encoders produced the same entry offsets and exact bytes, including the last entry's zero offset. The managed filename converters round-trip a name with CJK characters and an emoji using the full UTF-16LE surrogate pair. Pinned Go truncates the emoji to one code unit. The historical pre-Unix FILETIME example uses the raw helpers to reproduce the pinned unsigned result, which exceeds the `DateTimeOffset` calendar. The normal conversion returns Unix second −1 and 500,000,000 nanoseconds for the same FILETIME.
- The Go and managed consumers read the same fragmented READ and coalesced READ and ECHO frames and wrote the same framed ECHO bytes. The managed probe verifies cancellation and retry after a partial header and body, lease disposal, and a retained copy. `GetPayloadMemory()` borrows single-segment data directly and caches one pooled copy for a multi-segment frame. Use `Payload` to process a sequence without that copy. Keep the frame and connection alive through the last use of the view or any wire field parsed from it. For bytes that must outlive the frame, take a copy with `Payload.ToArray()`.
- Go's server framer reuses its writable slice while the next frame fits, and its client framer reads into storage supplied by the caller. In the Go oracle and the managed consumer, editing the current READ payload changes `abc` to `xyz`, and the following ECHO retains its original bytes. Managed callers can edit `GetWritablePayloadMemory().Span` until they dispose the frame or connection. A frame assembled across reads, a previously materialized multi-segment frame, and a contiguous array in the transport’s own stream or socket reader all reuse their buffers. A frame borrowed from a caller-supplied pipe gets a frame-owned pooled copy on first writable access, unless it already has one. Subsequent calls to all three accessors see edits. If a copy was needed, earlier views of the original pipe bytes retain those bytes for the lease. Acquire the writable view first when parsed fields must share later edits.
- Both pinned Go framers call `io.ReadFull` separately for the header and body. In a managed required read, EOF before the first byte of either part throws `DirectTcpEndOfStreamException`. With `DirectTcpRole.Server`, the message includes `transport: read frame header:` or `transport: read frame body:`. A partial header or body throws `EndOfStreamException` with `unexpected EOF`, with the same role-specific prefix. The optional read returns `null` at clean EOF and reports a missing or partial body as truncation. A header declaring a zero-byte payload produces an empty frame. [Go server framer](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/transport/frame.go) · [Go client fixture](../../tests/Smb.Transport.Tests/Reference/client/port_stream_test.go)
- On both pinned Go paths and the managed leave-open paths, a read stops at the end of the current frame. The managed fixtures then dispose the transport and read the five following bytes from a nonseekable stream or a TCP connection. Managed reads on an owned stream or socket can buffer subsequent frames. Managed operations accept cancellation tokens, and a canceled read can resume with its partial header and payload still available. [Handoff fixtures](../../tests/Smb.Transport.Tests/Reference/README.md)

## Regenerate

Run in Bash from the managed repository root with .NET 10 and set `upstream` to a Git checkout containing the pinned commit. The inventory reads Git objects directly. The oracle imports packages from an archive of the same commit. The managed probe builds in a separate console project using freshly packed NuGet packages and an isolated package cache.

```sh
set -e
set -o pipefail
repo=$PWD
upstream=/path/to/go-smb-server
audit="$repo/docs/wire-transport-api"
scratch=$(mktemp -d)
revision=d07dc723a2926177b4bc20c806d95cb2c3b1c70a
version=1.0.0-audit

GOTOOLCHAIN=go1.26.0 go run "$audit/inventory.go" "$upstream" > "$scratch/go-api.tsv"
mkdir "$scratch/go"
git --no-replace-objects -C "$upstream" archive "$revision" | tar -x -C "$scratch/go"
(cd "$scratch/go" && GOTOOLCHAIN=go1.26.0 go run -mod=readonly "$audit/oracle.go") > "$scratch/examples.tsv"

dotnet pack src/Smb.Wire/Smb.Wire.csproj --configuration Release --output "$scratch/packages" -p:PackageVersion="$version"
dotnet pack src/Smb.Transport/Smb.Transport.csproj --configuration Release --output "$scratch/packages" -p:PackageVersion="$version"
dotnet new console --output "$scratch/managed" --framework net10.0 --no-restore
cp "$audit/probe.cs.txt" "$scratch/managed/Program.cs"
dotnet add "$scratch/managed" package Smb.Wire --version "$version" --no-restore
dotnet add "$scratch/managed" package Smb.Transport --version "$version" --no-restore
dotnet restore "$scratch/managed" --source "$scratch/packages" --packages "$scratch/nuget-cache"
dotnet run --project "$scratch/managed" --configuration Release --no-restore -- \
  "$scratch/go-api.tsv" "$scratch/examples.tsv" "$scratch/mapped-api.tsv"
```

`mapped-api.tsv` appends the concrete managed target to each source row. In the extracted Go tree, run `GOTOOLCHAIN=go1.26.0 go test ./smb/wire ./smb/transport` to check the pinned packages. The transport package has no upstream test files. The oracle and the [stream fixtures](../../tests/Smb.Transport.Tests/Reference/README.md) exercise its public methods.

The audit on top of `bc01904` passed on Linux x64 with .NET SDK 10.0.114. The fresh package consumer mapped all 345 declarations against 64 example rows. Go 1.26.0 emitted identical rows on amd64 and 386, and regenerated all 79 wire vectors byte for byte. The pinned Go wire tests, both Go stream call fixtures, the Go client EOF fixture and all nine managed SMB Release suites passed, including 28 managed transport cases.

The caller-buffer update passed both pinned Go stream call fixtures and the client EOF fixture. All 33 managed transport cases passed in Release. The fresh package consumer verified caller-buffer reads and mapped all 345 declarations against 89 pinned example rows.
