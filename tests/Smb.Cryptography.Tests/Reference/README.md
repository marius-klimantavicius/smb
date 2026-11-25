# SMB cryptography reference fixtures

Run the C# assertions with `dotnet run --project tests/Smb.Cryptography.Tests -c Release`. The inputs for the transform, transcript and key derivation fixtures are synthetic. The Go client TestSign packet is copied from its published tests and is covered by the client license in the cryptography package. CMAC uses the RFC 4493 vectors.

To regenerate upstream values, use temporary writable copies of go-smb2 v1.1.0 (82da9adcf15307deb147fbe4a0732d0e0b657e2c) and go-smb-server d07dc723a2926177b4bc20c806d95cb2c3b1c70a. Copy the client oracle into the client root and the server oracle into the server's `smb/encryption` package.

- From the client copy run `go test -count=1 -run 'Test(PortOracle|PortPrimitiveOracle|KDF|Sign)$' -v` with Go 1.22.2. A missing client configuration message is expected outside the live interoperability suite.
- From the server copy run `GOTOOLCHAIN=go1.26.0 GODEBUG=cryptocustomrand=1 go test -count=1 -v ./smb/encryption ./smb/signing`. The setting permits the test's replacement random reader for a deterministic nonce.

## Go server public API

Go 1.26.0 builds `signing.go` for `smb/signing` and `ccm.go` plus `encryption.go` for `smb/encryption` at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. The table accounts for all five signing and seven encryption exports, including methods. [Pinned signing source](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing) [Pinned encryption source](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/encryption)

| Go symbol | `Smb.Cryptography` equivalent | Ordinary behavior |
| --- | --- | --- |
| `signing.Signer` | `SmbSigner` | AES-128-CMAC signer in the Go-equivalent mode. The Go struct has private state and callers use the returned pointer. The managed object implements `IDisposable`. |
| `signing.NewSigner` | `new SmbSigner(key)` | Both initialize from a 16-byte key and retain their own cipher state. Clearing the caller's key after construction leaves the signer usable. Go returns `(*Signer, error)`. The managed constructor takes `ReadOnlySpan<byte>` and an optional `SmbSigningAlgorithm` that defaults to `AesCmac`. |
| `(*Signer).Sign` | `SmbSigner.Sign(Span<byte>)` | Clears and rewrites bytes `[48, 64)` in place. The caller owns the `0x8` signed flag. Re-signing the same packet produces identical bytes. Go returns `error`. The managed method returns `void` and reports errors by exception. |
| `(*Signer).Verify` | `SmbSigner.Verify(Span<byte>)` | Saves the incoming signature, recomputes directly into the same field, and compares. A valid packet retains identical bytes. Go returns `(bool, error)`. The managed method returns `bool` and reports errors by exception. |
| `signing.DeriveSigningKey` | `SmbKeyDerivation.DeriveSigningKey` | Uses the label `SMB2AESCMAC\0` and context `SmbSign\0`. |
| `encryption.TransformHeaderSize` | `SmbTransformCipher.TransformHeaderSize` | Both constants are 52 bytes. |
| `encryption.AESCCM` | `SmbTransformCipher` with `Aes128Ccm` | SMB AES-128-CCM uses an 11-byte nonce within the 16-byte nonce field and a 16-byte tag. The Go struct has private state and callers use the returned pointer. The managed object implements `IDisposable`. |
| `encryption.NewAESCCM` | `new SmbTransformCipher(key)` | Both initialize from a 16-byte key and retain their own cipher state. Clearing the caller's key after construction leaves the cipher usable. Go returns `(*AESCCM, error)`. The managed constructor takes `ReadOnlySpan<byte>` and an optional `SmbCipherAlgorithm` that defaults to `Aes128Ccm`. |
| `(*AESCCM).Seal` | `SmbTransformCipher.Seal(ReadOnlySpan<byte>, ulong)` | Takes the session ID, generates a nonce, and returns a fresh transform containing header and ciphertext. The source plaintext remains unchanged and independent of the output. Go returns `([]byte, error)`. The managed method returns `byte[]` and reports errors by exception. |
| `(*AESCCM).Open` | `SmbTransformCipher.Open(Memory<byte>)` | Decrypts the payload in place, preserves the header, and returns the caller's payload region starting at byte 52. Go returns `([]byte, error)` and its slice can retain spare capacity from the transform backing array. The managed result is a fixed-length `Memory<byte>` view, and errors surface as exceptions. Both open a valid empty CCM payload. |
| `encryption.DeriveServerEncryptionKey` | `SmbKeyDerivation.DeriveServerEncryptionKey` | Uses `SMB2AESCCM\0` and `ServerOut\0` for server-to-client traffic. The matching managed client key is `DeriveClientDecryptionKey`. |
| `encryption.DeriveServerDecryptionKey` | `SmbKeyDerivation.DeriveServerDecryptionKey` | Uses `SMB2AESCCM\0` and `ServerIn \0`, including the space, for client-to-server traffic. The matching managed client key is `DeriveClientEncryptionKey`. |

All three KDFs preserve the caller's session key and return independent 16-byte results. The pinned Go functions return slices with capacity 32. The managed functions return arrays with 16 elements. The managed signing and cipher types also offer HMAC-SHA256 and AES-128-GCM respectively. `SignClient` sets the signed flag and hashes the packet supplied by the caller, which starts with a clear signature field. `OpenClient` takes the expected session ID and returns a fresh plaintext array while preserving the input transform.

### Reproduce the public API comparison

Run from the repository root with .NET 10 and Go toolchain selection enabled. The standalone .NET console references `Smb.Cryptography` through its public API. Both implementations sign the existing go-smb2 `TestSign` packet and check the same key bytes. Go regenerates the fixed CCM vectors. The console and Go test also exchange fresh transforms using the client-to-server and server-to-client keys. [Go fixture](server/port_oracle_test.go) [Managed consumer](PublicApi.cs.txt)

```sh
set -eu
repo=$PWD
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
ref="$repo/tests/Smb.Cryptography.Tests/Reference"
pin=github.com/sonroyaalmerol/go-smb-server@v0.2.1-0.20260715123731-d07dc723a292

GOTOOLCHAIN=go1.26.0 go mod download "$pin"
mkdir "$scratch/server"
cp -R "$(go env GOMODCACHE)/$pin/." "$scratch/server"
chmod -R u+w "$scratch/server"
cp "$ref/server/port_oracle_test.go" "$scratch/server/smb/encryption/"

dotnet new console -o "$scratch/consumer" --no-restore
dotnet add "$scratch/consumer/consumer.csproj" reference "$repo/src/Smb.Cryptography/Smb.Cryptography.csproj"
cp "$ref/PublicApi.cs.txt" "$scratch/consumer/Program.cs"
dotnet run --project "$scratch/consumer" -c Release -- seal "$scratch"
(
    cd "$scratch/server"
    GOTOOLCHAIN=go1.26.0 GODEBUG=cryptocustomrand=1 SMB_CRYPTO_EXCHANGE="$scratch" \
        go test -count=1 -v -run '^Test(PortOracle|PortPublicAPI|SealOpenRoundTrip|CMACSubkeys|CMACEmptyMessage|CMACOneBlock|CCMRFC3610Vector1)$' ./smb/encryption ./smb/signing
)
dotnet run --project "$scratch/consumer" -c Release --no-build -- open "$scratch"
```

## Go client primitives

`AesCmac.Create` and `Cmac` cover the AES and general block cipher paths from the pinned client. Both implementations report `BlockSize` as 16 and use the actual cipher block size for the tag and computation. The Triple DES fixtures check the 8-byte tag size, the 64-bit CMAC subkey polynomial, incremental appends, digest snapshots, and reset.

`Ccm` exposes the pinned client's nonce sizes 7–13 and even tag sizes 4–16. It uses the BCL provider where the bytes match and a block cipher fallback for platforms without native CCM, caller-supplied transforms, and empty payloads. The pinned Go client's associated-data length prefix switches from two bytes to six at `0x7f80`. The SP 800-38C format used by the BCL switches at `0xff00`. A fallback preserves the pinned format in the affected range. The Go oracle hashes the ciphertext followed by its tag for all 49 size combinations and six associated-data lengths. The C# suite checks the same bytes through both provider selections.

The Go client `Open` panics on a tag-only ciphertext. `Ccm.Decrypt` and `SmbTransformCipher.OpenClient` report the length error as a `CryptographicException` after verifying a valid tag. The pinned Go server and `SmbTransformCipher.Open` accept a tag-only ciphertext when its tag authenticates. The C# API accepts same-buffer encryption and decryption and represents out-of-range arguments and tag mismatches as exceptions. Both .NET decryption paths clear the destination on authentication failure. The Go server rejects after decrypting its buffer in place.
