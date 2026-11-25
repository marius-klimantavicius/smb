# SMB cryptography reference fixtures

Run the C# assertions with `dotnet run --project tests/Smb.Cryptography.Tests -c Release`. The inputs for the transform, transcript and key derivation fixtures are synthetic. The Go client TestSign packet is copied from its published tests and is covered by the client license in the cryptography package. CMAC uses the RFC 4493 vectors.

To regenerate upstream values, use temporary writable copies of go-smb2 v1.1.0 (82da9adcf15307deb147fbe4a0732d0e0b657e2c) and go-smb-server d07dc723a2926177b4bc20c806d95cb2c3b1c70a. Copy the client oracle into the client root and the server oracle into the server's `smb/encryption` package.

- From the client copy run `go test -count=1 -run 'Test(PortOracle|PortPrimitiveOracle|KDF|Sign)$' -v` with Go 1.22.2. A missing client configuration message is expected outside the live interoperability suite.
- From the server copy run `GOTOOLCHAIN=go1.26.0 GODEBUG=cryptocustomrand=1 go test -count=1 -v ./smb/encryption ./smb/signing`. The setting permits the test's replacement random reader for a deterministic nonce.

`AesCmac.Create` and `Cmac` cover the AES and general block cipher paths from the pinned client. The Triple DES fixtures check the 64-bit CMAC subkey polynomial, incremental appends, digest snapshots, and reset. The C# `BlockSize` gives the actual cipher block size. The Go value is always 16 even with an 8-byte cipher.

`Ccm` exposes the pinned client's nonce sizes 7–13 and even tag sizes 4–16. It uses the BCL provider where the bytes match and a block cipher fallback for platforms without native CCM, caller-supplied transforms, and empty payloads on Linux. The pinned Go client's associated-data length prefix switches from two bytes to six at `0x7f80`. The SP 800-38C format used by the BCL switches at `0xff00`. A fallback preserves the pinned format in the affected range. The Go oracle hashes the ciphertext followed by its tag for all 49 size combinations and six associated-data lengths. The C# suite checks the same bytes through both provider selections.

The C# API accepts a tag-sized input as an empty message when the tag authenticates, as required by the server transform. The Go client `Open` panics for an empty message. The C# API accepts same-buffer encryption and decryption and represents out-of-range arguments and tag mismatches as exceptions. Both .NET decryption paths clear the destination on authentication failure. The Go server rejects after decrypting its buffer in place.
