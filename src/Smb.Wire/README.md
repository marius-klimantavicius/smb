# SMB wire codecs

This project ports the `smb/wire` package of `sonroyaalmerol/go-smb-server` at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. It targets .NET 10 and has no package dependencies. [Pinned Go source](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire)

| Go surface | C# surface in `Smb.Wire` |
| --- | --- |
| Exported constants and `SMB2ProtocolId` | Same names on `WireConstants`. The protocol ID is exposed as a read-only span. |
| `Header`, `NewHeader`, `IsResponse` | `Header`, `Header.Create`, `Header.IsResponse` property. The header's `ProtocolId` property exposes the little-endian integer. |
| `ErrorResponse`, `NegotiateContext`, `NegotiateRequest`, `NegotiateResponse` | Same type names. |
| Types in `session.go` and `fileops.go` | Same type and member names. The 16-byte GUID, file ID, and signature fields use `WireId`. |
| Struct `Parse` and `Append` methods | `Parse` throws `WireFormatException` with the Go error text. `Append` extends the provided `ArrayBufferWriter<byte>`. |
| `ReadResponseAppend`, `ReadResponseAlloc`, `ReadResponseData`, `ReadResponseSetCount` | Same names on `WireResponses`. Reserve writable storage, fill the payload, and commit the actual count. |
| `WriteResponseAppend`, `QueryInfoResponseAppend`, `SetInfoResponseAppend`, `FlushResponseAppend`, `FileAllInformationAppend`, `LockResponseAppend`, `IoctlResponseAppend` | Same names on `WireResponses`. |
| `FileInfo`, `UTF16FromBytes`, `UTF16ToBytes`, `AppendFileDirInfo`, `AppendFileIdBothDirInfo`, `SetNextEntryOffset` | `FileInfo` and static methods on `FileSystemInformation` with .NET-style `Utf16` casing. Directory append methods return the offset into the passed writer. |
| `TimeToFiletime`, `FiletimeToTime` | Methods on `Filetime`. The inverse returns `FiletimeTimestamp`, which preserves the full Unix timestamp. Encoding and date conversion normalize the seconds and nanoseconds as Go's `time.Unix` does. Use `ToDateTimeOffset` or `TryToDateTimeOffset` for representable dates. |
| `NTError`, `NewNTError`, `Error` | `NtStatusException`, its public constructor, and its `Message` property. |

Variable-length request fields and negotiate context data borrow the supplied message through `ReadOnlyMemory<byte>`. Keep that memory available through the last use of a parsed field. The SMB 3.1.1 negotiate request receives the body alone. Session and file request parsers receive the entire SMB message.

Pass `ref Memory<byte>` and a prefix length to `ReadResponseAlloc` to reuse caller-owned storage or replace it with a larger buffer containing the prefix. The returned view includes the entire reservation. `ReadResponseSetCount` returns the committed slice, and the storage variable retains its full capacity for reuse. With `ArrayBufferWriter<byte>`, commit the actual count before writing anything else to the writer.

Set `NegotiateRequest.Dialects` and `Contexts` to construct a request model or replace its ordered offers after parsing. Use a `NegotiateContext` constructor or a `with` expression to supply a new context value. Assigning a collection keeps the supplied instance and its payloads. Parsing overwrites array entries and clears and refills writable context lists. Read-only context collections are replaced with a list. Parsed context `Data` views borrow the new message and reflect changes to its bytes.

Use `ParseWithDialectView(body)` for Go slice behavior. It parses the request and returns a writable `Memory<ushort>` over the offered dialects. Each view keeps its length. For example, if you retain a two-dialect view, then parse a one-dialect offer, editing that new view also changes the first entry of the retained view. When an offer exceeds capacity, the parser fills the old storage before moving to a larger buffer. Edits to the new buffer then affect only its views.

The `Dialects` property returns an exact-length array. Parsing updates the overlapping prefix of the previous array. If you supplied a three-element array, a two-dialect offer updates its first two entries, and a later three-dialect offer returns the supplied array again. Whenever the property's exact length is smaller than the parser's storage, its array is a copy. Retain the memory returned by `ParseWithDialectView` if callers need to share edits between parses.

For a `NegotiateContext[]`, `Contexts` can expose a shorter view of the supplied array and reuse the array when entries fit again. Growth past the array's length writes its prefix and publishes a list. With a writable list, every alias sees the updated count and entries, including when the list grows or clears.

The reference emits only a single 16-bit unit per Unicode scalar and replaces isolated surrogate units individually during decode. FILETIME decoding performs unsigned subtraction, which yields timestamps beyond the .NET calendar before the Unix epoch. QUERY_INFO reads `AdditionalInfo` and `Flags` from the first eight file-ID bytes. LOCK starts its element array at body offset 48.

Run the C# verification with `dotnet run -c Release --project tests/Smb.Wire.Tests/Smb.Wire.Tests.csproj` from the repository root. To regenerate the vectors, save that repository's absolute path as `port_root`, change to the pinned Go checkout, and run the following commands.

```sh
GOTOOLCHAIN=go1.26.0 go test ./smb/wire
GOTOOLCHAIN=go1.26.0 go run "$port_root/tests/Smb.Wire.Tests/generate-vectors.go" > "$port_root/tests/Smb.Wire.Tests/go-wire-vectors.txt"
```

When a filesystem supplies filename bytes, pass them to `FileSystemInformation.DecodeUtf8Name` before setting `FileInfo.Name` or calling `Utf16ToBytes`. It preserves valid Unicode scalars and emits one replacement character for each invalid UTF-8 byte, including each byte in an incomplete trailing sequence. Both directory record encoders then use the pinned server's two-byte encoding for each resulting scalar.
