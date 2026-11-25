# SMB cryptography reference fixtures

Run the C# assertions with `dotnet run --project tests/Smb.Cryptography.Tests -c Release`. The inputs for the transform, transcript and key derivation fixtures are synthetic. The Go client TestSign packet is copied from its published tests and is covered by the client license in the cryptography package. CMAC uses the RFC 4493 vectors.

To regenerate upstream values, use temporary writable copies of go-smb2 v1.1.0 (82da9adcf15307deb147fbe4a0732d0e0b657e2c) and go-smb-server d07dc723a2926177b4bc20c806d95cb2c3b1c70a. Copy the client oracle into the client root and the server oracle into the server's `smb/encryption` package.

- From the client copy run `go test -count=1 -run 'Test(PortOracle|KDF|Sign)$' -v` with Go 1.22.2. A missing client configuration message is expected outside the live interoperability suite.
- From the server copy run `GOTOOLCHAIN=go1.26.0 GODEBUG=cryptocustomrand=1 go test -count=1 -v ./smb/encryption ./smb/signing`. The setting permits the test's replacement random reader for a deterministic nonce.

The Linux .NET 10 OpenSSL CCM provider fails to seal an empty payload. The port uses an AES-block fallback for an empty payload or a platform without the native .NET CCM provider. The tests check the fallback against the pinned Go output for both empty and nonempty payloads. On authentication failure the .NET path clears the destination payload. The Go server rejects the result after decrypting its buffer in place. The C# assertion requires a rejection and checks that the failed buffer does not contain the plaintext.
