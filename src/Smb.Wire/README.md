# SMB wire codecs

This project ports the `smb/wire` package of `sonroyaalmerol/go-smb-server` at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. It targets .NET 10 and has no package dependencies. [Pinned Go source](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire)

| Go surface | C# surface in `Smb.Wire` |
| --- | --- |
| Exported constants and `SMB2ProtocolId` | Same names on `WireConstants`. The protocol ID is exposed as a read-only span. |
| `Header`, `NewHeader`, `IsResponse` | `Header`, `Header.Create`, `Header.IsResponse` property. The header's `ProtocolId` property exposes the little-endian integer. |
| `ErrorResponse`, `NegotiateContext`, `NegotiateRequest`, `NegotiateResponse` | Same type names. |
| Types in `session.go` and `fileops.go` | Same type and member names. The 16-byte GUID, file ID, and signature fields use `WireId`. |
| Struct `Parse` and `Append` methods | `Parse` throws `WireFormatException` with the Go error text. `Append` extends the provided `ArrayBufferWriter<byte>`. |
| `ReadResponseAppend`, `ReadResponseAlloc`, `ReadResponseData`, `ReadResponseSetCount` | Same names on `WireResponses`. Reserve writable storage, fill the data span, and commit the actual count before writing anything else to the same writer. |
| `WriteResponseAppend`, `QueryInfoResponseAppend`, `SetInfoResponseAppend`, `FlushResponseAppend`, `FileAllInformationAppend`, `LockResponseAppend`, `IoctlResponseAppend` | Same names on `WireResponses`. |
| `FileInfo`, `UTF16FromBytes`, `UTF16ToBytes`, `AppendFileDirInfo`, `AppendFileIdBothDirInfo`, `SetNextEntryOffset` | `FileInfo` and static methods on `FileSystemInformation` with .NET-style `Utf16` casing. Directory append methods return the offset into the passed writer. |
| `TimeToFiletime`, `FiletimeToTime` | Methods on `Filetime`. The inverse returns `FiletimeTimestamp`, which preserves the full Unix timestamp. Use `ToDateTimeOffset` or `TryToDateTimeOffset` for representable dates. |
| `NTError`, `NewNTError`, `Error` | `NtStatusException`, its public constructor, and its `Message` property. |

Variable-length request fields and negotiate context data borrow the supplied message through `ReadOnlyMemory<byte>`. Keep that memory available through the last use of a parsed field. The SMB 3.1.1 negotiate request receives the body alone. Session and file request parsers receive the entire SMB message.

Set `NegotiateRequest.Dialects` and `Contexts` to construct a request model or replace its ordered offers after parsing. Use a `NegotiateContext` constructor or a `with` expression to supply a new context value. Assigning a collection keeps the supplied instance and any borrowed payloads. Parsing uses parser-owned collection storage, which it reuses across parses. If you own a mutable input buffer, changes to its context bytes are visible through the parsed `Data` views.

The reference emits only a single 16-bit unit per Unicode scalar and replaces isolated surrogate units individually during decode. FILETIME decoding performs unsigned subtraction, which yields timestamps beyond the .NET calendar before the Unix epoch. QUERY_INFO reads `AdditionalInfo` and `Flags` from the first eight file-ID bytes. LOCK starts its element array at body offset 48.

Run the C# verification with `dotnet run -c Release --project tests/Smb.Wire.Tests/Smb.Wire.Tests.csproj` from the repository root. To regenerate the vectors, save that repository's absolute path as `port_root`, change to the pinned Go checkout, and run the following commands.

```sh
GOTOOLCHAIN=go1.26.0 go test ./smb/wire
GOTOOLCHAIN=go1.26.0 go run "$port_root/tests/Smb.Wire.Tests/generate-vectors.go" > "$port_root/tests/Smb.Wire.Tests/go-wire-vectors.txt"
```
