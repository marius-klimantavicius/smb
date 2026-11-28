# Phase 0 and 3 accounting for go-smb2 internals

The client pin is go-smb2 v1.1.0, commit `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. Its Go module ZIP SHA-256 is `ba6e7a391cc5dfea104dae7b3730c6333671f230853d5e0778972b9de1511f0b`. This accounts for every package under `internal/` and the standalone `Example` in the root. The client API, license provenance, full upstream suite and broader Samba runs have separate records. [Pinned source](https://github.com/hirochachacha/go-smb2/tree/82da9adcf15307deb147fbe4a0732d0e0b657e2c) · [Public API mapping](../src/Smb.Client/README.md#reference-api) · [License](../notices/go-smb2.LICENSE) · [Baseline and archive pins](upstream-baseline.md) · [Full Go client suite](../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers)

## Internal package mapping

| Pinned directory and files | Managed implementation and verification |
| --- | --- |
| `internal/crypto/ccm` — `ccm.go`, `cbc_mac.go`, `util.go` | `Ccm` exposes the 7–13 byte nonce and even 4–16 byte tag choices on an AES key or a caller-supplied 128-bit block transform. `CcmBlockCipher` supplies counter mode, CBC-MAC, padding, and the Go AAD length prefix at `0x7f80`. `SmbTransformCipher` frames SMB ciphertext, tag, nonce and associated data. The oracle compares all 49 nonce/tag combinations at six AAD lengths and the maximum 65,535-byte payload at nonce size 13. [Primitive oracle and managed verification](../tests/Smb.Cryptography.Tests/Reference/README.md#go-client-primitives) |
| `internal/crypto/cmac` — `cmac.go` | `Cmac` derives both subkeys, supports 64- and 128-bit ciphers, retains the final block, supports incremental appends, leaves state intact when reading the current tag, and resets it on demand. `AesCmac` specializes for AES and `SmbSigner` uses it in SMB 3 signing. The vectors exercise incremental Triple DES and AES. [Primitive oracle and managed verification](../tests/Smb.Cryptography.Tests/Reference/README.md#go-client-primitives) |
| `internal/erref` — `erref.go`, `ntstatus.go`, `mkntstatus.go` | `SmbStatus` has identical canonical name and text for all 1,791 distinct status values. The Go file defines 1,794 constant names because three values have aliases. All aliases share numeric lookups. Unknown status text is empty in both implementations. `SmbResponseException` retains the numeric status. The pinned web-table generator has the `ignore` tag and its checked-in output is the source of truth. [Managed table](../src/Smb.Client/SmbStatus.cs) · [Pinned status table](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/internal/erref/ntstatus.go) |
| `internal/msrpc` — `msrpc.go` | `Msrpc` writes `Bind` and `NetShareEnumAllRequest`, decodes BIND_ACK and response header fields, and reads NDR level-zero and level-one share lists. The BIND_ACK result exposes the max transmit and receive fragment sizes and association group ID. The response header exposes allocation hint, context ID and cancel count. `SmbSession.ListShareNamesAsync` mounts `IPC$`, exchanges PDUs on `srvsvc`, assembles response fragments, and tears down the pipe and tree. The fixtures check BIND, both enum-request levels, decoded fields and malformed responses. [RPC codec](../src/Smb.Client/Msrpc.cs) · [Share listing](../src/Smb.Client/SmbSession.ShareNames.cs) · [Go probe](../tests/Smb.Client.Tests/Reference/probe-go-internal-codecs.go) |
| `internal/ntlm` — `client.go`, `server.go`, `session.go`, `ntlm.go` | `NtlmInitiator` handles the raw client exchange. `NtlmStandaloneServer` exposes account setup, challenge, authentication and session retrieval over `NtlmServer`. `NtlmMessages` and `NtlmCrypto` implement security buffers, AV pairs, target information, MD4/HMAC-MD5, the NTLMv2 proof and RC4 key exchange. `NtlmSession` exposes user, session key, the five target names, signatures, sealing and unsealing with per-direction signing and sealing state. Fixtures cover raw client/server negotiation, keys, metadata, signatures and protected messages. [NTLM reference fixtures](../tests/Smb.Authentication.Tests/Reference/README.md) |
| `internal/smb2` — `const.go`, `dtyp.go`, `fscc.go`, `iface.go`, `packet.go`, `request.go`, `response.go`, `smb2.go`, `util.go` | `ClientWireConstants` covers constants and protocol IDs. `ClientRequestHeader` encodes outbound headers and `Header` parses inbound headers. `WireId`, `SmbTransformCipher` and `ClientConnection` cover IDs, transform slices, packet routing, signing and encryption. `ClientRequestWire`, `ClientResponseWire`, `ClientNegotiateWire` and shared `Smb.Wire` codecs cover the supported command bodies and negotiate/create contexts. Their typed records, buffer writers and bounded readers supply the work done by Go's `Packet`, `Encoder` and `Decoder` interfaces. `ClientFiletime` and `ClientSid` cover the DTYP records. `ClientErrorWire`, `ClientFileWire`, `ClientMetadataWire` and `ClientCopyWire` cover error contexts, reparse data, directory information, file information, quota and copy-chunk records. `SmbFile.StatFileSystemCoreAsync` reads all five full-size filesystem fields. `ClientWire` supplies endian, alignment and UTF-16 helpers. [Command-by-command mapping](../src/Smb.Client/REFERENCE-COVERAGE.md#packet-directions) · [Packet and constant oracles](../tests/Smb.Client.Tests/README.md#pinned-go-packet-vectors) |
| `internal/spnego` — `spnego.go` | `SpnegoToken` encodes and decodes NegTokenInit, NegTokenInit2, and NegTokenResp with typed mechanism lists, flags, tokens, hints, state and MICs. `SpnegoInitiator` drives the client exchange. The fixtures exercise both initial forms, optional successful response state, challenge state and mechanism ordering. [SPNEGO fixtures](../tests/Smb.Authentication.Tests/ProtectionTests.cs) |
| `internal/utf16le` — `utf16le.go` | `ClientWire.Utf16ByteCount`, `Utf16(string, Span<byte>)`, `Utf16(string)` and `Utf16(ReadOnlySpan<byte>)` cover the four operations. RPC writes its server name directly into the PDU. The probes use `A📄\0` to check an eight-byte encoding, preserve bytes beyond the caller buffer's written region, drop one terminal NUL, ignore an odd trailing byte and replace an unpaired surrogate. An empty allocating encode is a zero-length .NET array and a nil Go slice. [Managed probe assertions](../tests/Smb.Client.Tests/HelperTests.cs) · [Go probe](../tests/Smb.Client.Tests/Reference/probe-go-internal-codecs.go) |

With Go 1.22.2, `go test -count=1 -v ./internal/...` passed all 13 pinned tests across CCM (1), CMAC (1), NTLM (8) and SPNEGO (3). The remaining four directories compile and have no upstream test files. The RPC, UTF-16, NTSTATUS, packet and constant probes supply direct evidence for those directories.

The gaps addressed here were the caller-buffer UTF-16 encoder and byte-count helper, the typed RPC response headers, and the nondefault RPC enum request encoding. For a level-zero request the Go encoder writes a level-zero selector followed by a level-one container selector. The managed bytes now match. Ordinary standalone operations use level one. The pinned `internal/smb2` defines command constants for lock, echo, change notifications and oplock breaks. Its request and response files contain headings for those operations and no corresponding packet types. The root standalone client provides no operations for those commands.

## Client request headers and share enumeration

The raw client LOGOFF vector sets the async flag, channel sequence `0x1234`, status `0xfedcba98`, tree ID `0x11223344`, and async ID `0x0102030405060708`. Both client encoders write `34120000` at byte 8 and `0000000044332211` at byte 32. With a zero channel sequence and tree ID, they write the status and async ID as `98badcfe` and `0807060504030201`. The shared server header writes the status and uses the async flag to select the ID field. The public LOGOFF tests capture the outbound packet and verify that both overlapping fields are zero for ordinary requests. [Pinned encoder](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/internal/smb2/packet.go#L7-L51) · [Client encoder](../src/Smb.Client/ClientRequestWire.cs) · [Server codec](../src/Smb.Wire/Header.cs) · [Managed packet assertions](../tests/Smb.Client.Tests/PacketCodecTests.cs)

With a complete level-zero SRVSVC reply containing share `A` and a terminal Windows result of 5, Go's `Session.ListSharenames` and .NET's `SmbSession.ListShareNamesAsync` both return `["A"]` successfully. The managed decoder checks the result field on a final RPC fragment. In the overflow path, when the initial READ leaves one complete non-final fragment containing all declared names and comments, both clients return the names and close the pipe. The paired fixtures place the fragment boundary immediately before the trailer and four bytes into it. They cover both an empty initial READ and a READ that supplies the rest of the first fragment. At `6045383`, the level-one fixture splits the records for `docs`, `media`, and `print` across two or three fragments, including their comments. With 40 bytes in the overflow IOCTL, Go and C# both request 4,240 bytes first and 4,280 bytes for each subsequent fragment containing records. Both send CLOSE immediately after the last comment and return all three names in order. The managed public API tests also reject a truncated fragment, an unexpected presentation context ID and an out-of-range NDR name offset. [Pinned public API](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/client.go#L117-L223) · [Go fixture](../tests/Smb.Client.Tests/Reference/share-names_test.go) · [Managed fixture](../tests/Smb.Client.Tests/ResponseBufferTests.cs)

On `STATUS_BUFFER_OVERFLOW`, both clients read the remainder of the 4,280-byte RPC receive window at pipe offset zero. The scripted peer supplied either 8 or 40 bytes initially and observed READ lengths of 4,272 and 4,240. A successful IOCTL containing only the first fragment of an incomplete list returned a `listSharenames` error and proceeded directly to pipe cleanup. [Go and managed reproduction commands](#reproduction)

The same fixture splits the name descriptor across two RPC response fragments. With 40 bytes in the IOCTL reply, both clients read the remaining 16 bytes of the first fragment, requested 4,280 bytes for the second, and returned `A`. With a complete 68-byte first fragment in the overflow IOCTL and the result trailer in the second fragment, both clients requested 4,212 bytes for the continuation and returned `A`.

When the peer refused the first continuation READ, both clients reported a single `listSharenames srvsvc` path error. For `STATUS_ACCESS_DENIED` the cause was a permission error. For `STATUS_END_OF_FILE` it was the peer's SMB status. Both paths closed the pipe and disconnected the tree. A separate Samba 4.19.5-Ubuntu comparison used 3 and 180 read-only shares named `共有-📄-0` onward, each with the comment `Shared archive for the test fixture`. Both public clients returned all 4 and 181 names respectively, including `IPC$`, in the same order. [Pinned Go fixtures](../tests/Smb.Client.Tests/Reference/share-names_test.go) · [Managed fixtures](../tests/Smb.Client.Tests/ResponseBufferTests.cs)

With the decoder from `6045383`, pinned go-smb2 and the NuGet client returned the same ordered lists on Samba 4.19.5 and 4.22.10. The small case returned three configured Unicode names and `IPC$`. The large case returned all 180 configured names and `IPC$`. To repeat the 4.22.10 check from the repository root, run `python3 tests/Smb.Client.Tests/Reference/run-client-example.py --list-shares`. The runner checks each client's list against the configured names, compares their order, and requires successful LOGOFF. [Replay runner](../tests/Smb.Client.Tests/Reference/run-client-example.py)

On authenticated SMB 2.1 against Samba 4.22.10 with optional signing, 20 configured catalog shares plus `share` and `IPC$` fit in one continuation READ of 3,256 bytes after the initial 1,024 bytes. With 120 catalog shares, both clients followed that READ with three 4,280-byte READs and returned all 122 names in the same order. The catalogs used names `catalog000` onward and comments `Ordinary listed share 000` onward. With signing required on a fresh Samba instance, the first client received an unsigned `STATUS_PENDING` for the bind IOCTL and returned a signing error. Reversing client order reproduced that outcome for C#. Subsequent signed IOCTL replies let both clients return all 22 names with a single 3,256-byte READ.

## Reproducible differences

| Input | Pinned Go | Managed |
| --- | --- | --- |
| The fixture's 24-byte BIND_ACK prefix with the matching call ID | `BindAckDecoder.IsInvalid()` is false. The public listing path also checks the call ID. | `DecodeBindAck` rejects the absent presentation context and mismatched fragment length with `SmbInvalidResponseException`. |
| NTLM sealing in either direction with fresh ESS sessions using key bytes 1 through 16, starting sequence 11, and the oracle's fixed message | `Unseal` returns `signature mismatch` and sequence 0 in both directions. Go combines the client and server RC4 handles in the encrypted-message paths. | `Unseal` returns the supplied plaintext in both directions. Each direction uses its own keystream for payload and signature. The pinned client's authentication path uses sign-only NTLM mechanism protection. |

The BIND_ACK row is covered by the [Go probe](../tests/Smb.Client.Tests/Reference/probe-go-internal-codecs.go) and [managed client assertions](../tests/Smb.Client.Tests/HelperTests.cs). The directional NTLM behavior is covered by the [Go protection oracle](../tests/Smb.Authentication.Tests/Reference/client/port_ntlm_protection_oracle_test.go) and [managed assertions](../tests/Smb.Authentication.Tests/ProtectionTests.cs).

## Client CMAC and CCM behavior

For Triple DES, go-smb2 reports `Size()` as 8 and `BlockSize()` as 16. Managed `Cmac` reports the same values through `TagSize` and `BlockSize` and uses 8-byte cipher blocks for the computation. Both produce the same tag bytes. [Go probe](../tests/Smb.Client.Tests/Reference/probe-go-internal-codecs.go) · [Managed cryptography assertions](../tests/Smb.Cryptography.Tests/CryptographyTests.cs)

For the probe's empty CCM payload with a 13-byte nonce and a 4-byte tag, `Seal` and `Encrypt` produce `8bdc3502`. Go client `Open` panics on a tag-only ciphertext. Managed `Ccm.Decrypt` and `SmbTransformCipher.OpenClient` verify the tag and report the length error with `CryptographicException` if it authenticates. A bad tag raises `AuthenticationTagMismatchException`. The pinned Go server and managed `SmbTransformCipher.Open` authenticate and return an empty payload. [CCM reproduction](../tests/Smb.Cryptography.Tests/Reference/README.md#go-client-primitives) · [Go server fixture](../tests/Smb.Cryptography.Tests/Reference/server/port_oracle_test.go)


## Standalone example on authenticated loopback

The pinned example's final comment is ordinary output documentation, so the Go test harness never executes it as a checked example. The two fixture clients use the same create, write, seek to start, read to EOF, close and remove sequence for `hello.txt`. Both use the default dialect offer and the NTLMv2 examples' synthetic `WORKGROUP\alice` account, an explicit UNC share, and a temporary loopback port. The runner checks the file output and all cleanup steps. It checks LOGOFF independently because the source example defers LOGOFF and discards its return value. [Pinned example](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/example_test.go) · [Go fixture](../tests/Smb.Client.Tests/Reference/client-example.go) · [.NET fixture](../tests/Smb.Client.Tests/Reference/ClientExample.cs.txt)

| Client | Server | File workflow | LOGOFF |
| --- | --- | --- | --- |
| Pinned Go | Pinned Go | `Hello world!` and empty share | `invalid response error: unverified packet returned` |
| Packaged .NET | Pinned Go | `Hello world!` and empty share | Same signature error |
| Pinned Go | Managed | `Hello world!` and empty share | Success |
| Packaged .NET | Managed | `Hello world!` and empty share | Success |

The packaged consumer restores `Smb.Client` and its four dependencies from a fresh local feed into an isolated package cache. Its project has one direct `PackageReference`. The runner verifies the pinned SHA-256 of each Go module ZIP and builds from a fresh extraction. If Go reports an origin commit, it must match the pinned revision. The pinned server is `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. This run used Linux x64, Go 1.22.2 for the client, Go 1.26.0 for the server, .NET SDK 10.0.114 and runtime 10.0.14, and Python 3.12.3. [Example runner](../tests/Smb.Client.Tests/Reference/run-client-example.py) · [Module ZIP hashes](upstream-baseline.md#source-integrity)

The managed interoperability runner also passed its `pinned-go` and `pinned-csharp` profiles against those authenticated loopback hosts. Both runs negotiated SMB 3.0.2 with optional signing and no encryption. The profiles verified the hosts' pinned empty `srvsvc` share list through the updated RPC decoder. [Interop flags and runner](../tests/Smb.Client.Tests/README.md#smb-client-fixtures) · [RPC assertion](../tests/Smb.Client.Tests/HelperTests.cs)

## Reproduction

Run the example and managed suites from the managed repository root.

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py
dotnet run --project tests/Smb.Client.Tests -c Release
dotnet run --project tests/Smb.Authentication.Tests -c Release
dotnet run --project tests/Smb.Cryptography.Tests -c Release
```

For the standalone Go package and codec checks, copy the pinned module into a writable temporary directory and run the probes there.

```sh
set -eu
repo=$PWD
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
GOTOOLCHAIN=go1.22.2 go mod download github.com/hirochachacha/go-smb2@v1.1.0
source_dir="$(go env GOMODCACHE)/github.com/hirochachacha/go-smb2@v1.1.0"
cp -R "$source_dir/." "$scratch/"
chmod -R u+w "$scratch"
mkdir -p "$scratch/internal-probe" "$scratch/cmd/share-names-oracle"
cp "$repo/tests/Smb.Client.Tests/Reference/probe-go-internal-codecs.go" "$scratch/internal-probe/main.go"
cp "$repo/tests/Smb.Client.Tests/Reference/generate-read-file.go" \
    "$repo/tests/Smb.Client.Tests/Reference/file-close_test.go" \
    "$repo/tests/Smb.Client.Tests/Reference/share-names_test.go" "$scratch/cmd/share-names-oracle/"
cp "$repo/tests/Smb.Authentication.Tests/Reference/client/port_ntlm_protection_oracle_test.go" "$scratch/internal/ntlm/"
cd "$scratch"
export GOTOOLCHAIN=go1.22.2 GOWORK=off
go test -count=1 -v ./internal/...
go run -mod=readonly ./internal-probe
go test -mod=readonly -count=1 -v ./cmd/share-names-oracle -run '^TestShareNamesAndLogoff$'
```
