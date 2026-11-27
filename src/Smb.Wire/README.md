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
| `TimeToFiletime`, `TryTimeToFiletime`, `FiletimeToTime` | Methods on `Filetime`. Decoding returns the signed Unix seconds and the nonnegative nanosecond remainder of a FILETIME. Zero maps to Go's zero-time sentinel in both directions. Encoding truncates to 100 ns and checks the FILETIME range. Use `ToDateTimeOffset` or `TryToDateTimeOffset` for projection to the .NET calendar. |
| `TimeToRawFiletime`, `RawFiletimeToTime` | Reproduce the pinned Go implementation's unsigned epoch subtraction and wraparound for historical vectors. |
| `NTError`, `NewNTError`, `Error` | `new NtStatusException()` creates a zero status, `new NtStatusException(uint)` sets an explicit status, and `Message` formats the current value. |

Variable-length request fields and negotiate context data borrow the supplied message through `ReadOnlyMemory<byte>`. Keep that memory available through the last use of a parsed field. The SMB 3.1.1 negotiate request receives the body alone. Session and file request parsers receive the entire SMB message.

Pass `ref Memory<byte>` and a prefix length to `ReadResponseAlloc` to reuse caller-owned storage or replace it with a larger buffer containing the prefix. The returned view includes the entire reservation. `ReadResponseSetCount` returns the committed slice, and the storage variable retains its full capacity for reuse. With `ArrayBufferWriter<byte>`, commit the actual count before writing anything else to the writer.

Set `NegotiateRequest.Dialects` and `Contexts` to construct a request model or replace its ordered offers after parsing. Use a `NegotiateContext` constructor or a `with` expression to supply a new context value. Assigning a collection keeps the supplied instance and its payloads. Parsed context `Data` views borrow the new message and reflect changes to its bytes.

Use `ParseWithContextDataViews(body)` when you have a writable request body. It returns one writable `Memory<byte>` slice per context, in wire order. Each slice covers the declared payload and edits also appear in `Contexts[i].Data`. Retained payload slices keep their lengths and refer to the original body after another parse. An empty payload has a zero-length slice at its declared offset, and a request without contexts returns an empty list.

`SetDialectStorage(segment, count)` and `SetContextStorage(segment, count)` let the caller set the initial offer length and reserve additional slots in the same array. For example, a three-slot segment and a count of one expose one entry immediately. The parser can use the next two slots without reallocating. On growth, it fills the segment before switching arrays. `DialectView` returns the live dialect slice after either setup or parsing.

Use `ParseWithDialectView(body)` for Go slice behavior. It parses the request and returns a writable `Memory<ushort>` over the offered dialects. Each view keeps its length. For example, if you retain a two-dialect view, then parse a one-dialect offer, editing that new view also changes the first entry of the retained view. When an offer exceeds capacity, the parser fills the old storage before moving to a larger buffer. Edits to the new buffer then affect only its views.

The `Dialects` property returns an exact-length array. Parsing updates the overlapping prefix of the previous array. If you supplied a three-element array, a two-dialect offer updates its first two entries, and a later three-dialect offer returns the supplied array again. Whenever the property's exact length is smaller than the parser's storage, its array is a copy. Retain the memory returned by `ParseWithDialectView` if callers need to share edits between parses.

Parsed context views keep their lengths while reparsing updates their shared entries. An array or `ArraySegment<NegotiateContext>` can supply the initial storage. A segment limits reuse to its count, and growth fills that storage before switching to a larger array. When you assign a writable list, parsing clears and refills that list, so all its aliases see the updated count. Other read-only collections are replaced with parser-owned storage.

Filename encoders and decoders use UTF-16LE. Supplementary characters occupy two code units, isolated surrogate units decode as U+FFFD, and a trailing odd byte is ignored. FILETIME decoding performs unsigned subtraction, which yields timestamps beyond the .NET calendar before the Unix epoch. QUERY_INFO reads `AdditionalInfo` and `Flags` at body offsets 16 and 20 and the file ID at 24. LOCK reads its element array at body offset 24. [QUERY_INFO request layout](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d623b2f7-a5cd-4639-8cc9-71fa7d9f9ba9)

Run the C# verification with `dotnet run -c Release --project tests/Smb.Wire.Tests/Smb.Wire.Tests.csproj` from the repository root. To regenerate the vectors, save that repository's absolute path as `port_root`, change to the pinned Go checkout, and run the following commands.

```sh
GOTOOLCHAIN=go1.26.0 go test ./smb/wire
GOTOOLCHAIN=go1.26.0 go run "$port_root/tests/Smb.Wire.Tests/generate-vectors.go" > "$port_root/tests/Smb.Wire.Tests/go-wire-vectors.txt"
```

When a filesystem supplies filename bytes, pass them to `FileSystemInformation.DecodeUtf8Name` before setting `FileInfo.Name` or calling `Utf16ToBytes`. It preserves valid Unicode scalars and emits one replacement character for each invalid UTF-8 byte, including each byte in an incomplete trailing sequence. Directory records count the encoded UTF-16LE bytes, including four bytes per supplementary character.
