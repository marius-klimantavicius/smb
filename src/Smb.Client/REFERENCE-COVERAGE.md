# go-smb2 v1.1.0 client reference coverage

The standalone client is based on revision `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. The public API mapping is in [README.md](README.md). Go `internal` packet helpers remain internal to the C# client. The server's shared wire project keeps its own pinned Go server conventions. [Pinned go-smb2 source](https://github.com/hirochachacha/go-smb2/tree/82da9adcf15307deb147fbe4a0732d0e0b657e2c)

## Packet directions

| Pinned file or family | Encode | Decode |
| --- | --- | --- |
| SMB2 header and file IDs | `ClientRequestHeader.EncodeAt`, `WireId`, `ClientFileWire.WithId` | `Header.Parse`, `ClientConnection.ProcessFrame`, `WireId`. File ID properties are the first and last eight bytes. |
| Negotiate and 3.1.1 contexts | `ClientNegotiateWire.EncodeRequest`, `EncodeHashContext`, `EncodeCipherContext`, `ClientResponseWire.EncodeNegotiate` | `ClientNegotiateWire.DecodeRequest`, `DecodeContext`, `DecodeHashContext`, `DecodeCipherContext`, `ClientResponseWire.DecodeNegotiate` |
| Session setup | `ClientRequestWire.EncodeSessionSetup`, `ClientResponseWire.EncodeSessionSetup` | `ClientRequestWire.DecodeSessionSetup`, `ClientResponseWire.DecodeSessionSetup` |
| Logoff and tree disconnect | `ClientRequestWire.EncodeEmpty`, `ClientResponseWire.EncodeEmpty` | `ClientRequestWire.DecodeEmpty`, `ClientResponseWire.DecodeEmpty` |
| Tree connect | `ClientRequestWire.EncodeTreeConnect`, `Smb.Wire.TreeConnectResponse.Append` | `Smb.Wire.TreeConnectRequest.Parse`, `ClientResponseWire.DecodeTreeConnect` |
| Create, including contexts | `ClientRequestWire.EncodeCreate`, `ClientResponseWire.EncodeCreate` | `ClientRequestWire.DecodeCreate`, `ClientResponseWire.DecodeCreate` |
| Close | `ClientRequestWire.EncodeClose`, `Smb.Wire.CloseResponse.Append` | `Smb.Wire.CloseRequest.Parse`, `ClientResponseWire.DecodeClose` |
| Flush | `ClientRequestWire.EncodeFlush`, `ClientResponseWire.EncodeEmpty` | `ClientRequestWire.DecodeFlush`, `ClientResponseWire.DecodeEmpty` |
| Read and write, including channel fields | `ClientRequestWire.EncodeRead`, `EncodeWritePrefix`, `EncodeWrite`, `ClientResponseWire.EncodeRead`, `EncodeWrite` | `ClientRequestWire.DecodeRead`, `DecodeWrite`, `ClientResponseWire.DecodeRead`, `DecodeWrite` |
| Cancel | `ClientRequestWire.EncodeEmpty` with `CmdCancel` and the async or sync header fields | `ClientRequestWire.DecodeEmpty`. Public cancellation stops the local wait, matching the reference client. An interim response can return credits before a request is canceled. Replies to retired requests are discarded. |
| IOCTL | `ClientRequestWire.EncodeIoctl`, `ClientResponseWire.EncodeIoctl` | `ClientRequestWire.DecodeIoctl`, `ClientResponseWire.DecodeIoctl` |
| Query directory | `ClientRequestWire.EncodeQueryDirectory`, `ClientResponseWire.EncodeInfo` | `Smb.Wire.QueryDirectoryRequest.Parse`, `ClientFileWire.InfoBuffer`, `DirectoryEntries` |
| Query information | `ClientRequestWire.EncodeQueryInfo`, `ClientResponseWire.EncodeInfo` | `ClientRequestWire.DecodeQueryInfo`, `ClientFileWire.InfoBuffer` |
| Set information | `ClientRequestWire.EncodeSetInfo`, `ClientResponseWire.EncodeEmpty` | `ClientRequestWire.DecodeSetInfo`, `ClientResponseWire.DecodeEmpty` |
| Errors and context items | `ClientErrorWire.EncodeError`, `EncodeContexts`, `EncodeRequiredBufferLength`, `EncodeSymbolicLinkError` | `ClientErrorWire.DecodeError`, `DecodeContext`, `DecodeRequiredBufferLength`, `DecodeSymbolicLinkError` |
| File metadata and filesystem information | `ClientMetadataWire` write helpers for basic, link, rename, disposition, position and end-of-file data | `ClientMetadataWire` read helpers for basic, standard, all and scalar data. `SmbFile.StatFileSystemCoreAsync` reads full filesystem capacity. |
| SID and quota | `ClientSid.Encode`, `ClientMetadataWire.EncodeQueryQuota` | `ClientSid.Decode`, `ClientMetadataWire.DecodeQuota` |
| Symbolic-link reparse records | `ClientFileWire.EncodeSymlink` | `ClientFileWire.DecodeSymlink`, `ClientErrorWire.ReadLinkNames` |
| Copy chunk | `ClientCopyWire.EncodeCopy`, `ClientCopyChunk.Encode` | `ClientCopyWire.DecodeResumeKey` and `DecodeCopy` read the resume key, context and copy result counters. |

The 273 named constants and protocol signatures from `const.go` and `fscc.go` are present in `ClientWireConstants`. The pinned client `internal/smb2` package contains command identifiers and section headings for lock, echo, change notification and oplock break. Its packet declarations end at the directions in the table. The standalone client offers no separate operations for these commands.

`ClientConnection` composes each typed packet body with a `ClientRequestHeader` before signing or encryption. The request encoder gives a nonzero channel sequence precedence over status and a nonzero tree ID precedence over the async ID. `ClientConnection` owns the message ID, credits and routing.

## File offsets

The pinned client's sequential `Read`, `Write` and `WriteString` return a path error and move the position back one byte when the starting offset is negative, including with empty input. The .NET APIs apply the same position change and throw `SmbPathException` with an `ArgumentOutOfRangeException` as its inner exception. Positional `ReadAtAsync` throws `ArgumentOutOfRangeException` directly. `WriteAtAsync` wraps it in `SmbPathException`. Positional calls leave the current position in place, and negative starting offsets produce no SMB request.

Moving back one byte from the minimum signed offset wraps to the maximum signed offset. Within a READ or WRITE, both clients encode the starting offset plus the bytes already transferred as an unsigned 64-bit wire offset. Chunks after `long.MaxValue` can therefore set the high bit. A successful sequential transfer advances the signed position with wraparound. A subsequent operation, including the next buffered copy iteration, applies the negative starting offset check. Server-side COPYCHUNK also preserves the high bit in both source and destination offsets. [Pinned Go comparison](../../tests/Smb.Client.Tests/README.md#pinned-go-file-offset-boundary)

The pinned client's `Write` and `WriteString` add their `-1` result to the starting position on transport or server errors, even after the server accepts part of the write. The .NET sequential write APIs apply the same one-byte decrement and report the failure with `SmbPathException`.

## Related packages

| Go package | C# mapping and direction |
| --- | --- |
| `smb2` | `Smb.Client` public APIs, private connection and credit account, and operation-specific request and reply bodies. `IAuthenticationInitiator` and `NtlmInitiator` are in `Smb.Authentication`. |
| `internal/erref` | `SmbStatus.GetName` and `GetMessage` read the 1,791 unique NTSTATUS records from the pinned table. `SmbResponseException.Status` keeps the numeric status. `mkntstatus.go` has an `ignore` build tag and is a generator outside the Go runtime. |
| `internal/msrpc` | `Msrpc.EncodeBind` and `EncodeShareEnum` write the two request types. `DecodeBindAck`, `DecodeResponseHeader` and the NDR readers consume Bind ACK and share enumeration replies. The client aggregates fragments and returns decoded share names. |
| `internal/utf16le` | `ClientWire.Utf16ByteCount` counts encoded bytes. `ClientWire.Utf16` encodes into caller memory or a new array and decodes little-endian UTF-16, including surrogate pairs. The reader drops a single terminal NUL as the Go client does. |
| `internal/ntlm` | `Smb.Authentication.NtlmInitiator` writes negotiate and authenticate messages, and reads a challenge. `NtlmServer` reads negotiate and authenticate, and returns the challenge. `NtlmSession` owns the exported session key and mechanism signatures. |
| `internal/spnego` | `Smb.Authentication.SpnegoInitiator` runs the normal exchange. `SpnegoToken` owns the ASN.1 request, response and mechanism list encoding and decoding. |
| `internal/crypto/ccm` and `internal/crypto/cmac` | `Smb.Cryptography.Ccm`, `CcmBlockCipher` and `SmbTransformCipher` write and authenticate CCM transforms. `Cmac`, `AesCmac` and `SmbSigner` compute and verify signatures. `SmbKeyDerivation` and `SmbPreauthentication` implement the connection and session helpers. |
| `transport.go` | `Smb.Transport.DirectTcpConnection` reads length-prefixed frames and writes the prefix and payload. `DirectTcpFrame` owns the borrowed frame. The SMB client copies a successful READ to caller memory during frame processing. |

## Build tags and defaults

- The Go 1.16 build tags apply to `client_fs.go` and its filesystem-adapter tests. The .NET 10 client always includes `SmbShare.DirFS` and `SmbDirectoryFileSystem`.
- The Go `ignore` build tag excludes `internal/erref/mkntstatus.go` from the runtime.
- `feature.go` offers dialects 3.1.1, 3.0.2, 3.0, 2.1 and 2.0.2, in that order. The default C# dialect request advertises the same list, large MTU and encryption, SHA-512 preauthentication, and AES-128-GCM followed by AES-128-CCM. A single dialect request has contexts for SMB 3.1.1 only. The maximum default credit balance is 128 and symlink traversal stops after eight create attempts.
- `NORMALIZE_PATH`, `PathSeparator` and the deprecated aliases are included in the public API mapping. A zero client GUID is filled from the system cryptographic random generator.

## Fixture-specific behavior

The client packet fixtures retain the pinned wire behavior in both directions. For example, the READ response encoder writes data offset 16, IOCTL response input and output can overlap, and the SMB 3.1.1 context length is written at offset two by the Go error encoder even though its decoder reads byte count at offset four. The SID encoder shifts out the low authority byte. A create name can leave alignment bytes before the context offset, which the pinned context-length validator counts again. The TREE_DISCONNECT response reports a four-byte size while its encoder writes a full header. The Go generator supplies enough memory for that encoder.
