# Pinned gokrb5 crypto vectors

The managed suite replays the 70 published vector cases from the 15 crypto tests listed below at gokrb5 v8.4.4, commit `47cd2e7744531465a983bf457bac38e6ad8f4684`. Each vector table retains upstream row order and reports the row number on failure. The inputs are published RFC and Go test fixtures. [Pinned crypto source](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto)

| Package | Go test | Rows | Managed assertions |
| --- | --- | ---: | --- |
| `crypto` | `TestAes128CtsHmacSha196_StringToKey` | 7 | PBKDF2 and final key for 1, 2 and 1200 iterations with `ATHENA.MIT.EDUraeburn`, 5 with the eight-byte salt, 1200 with 64-byte and 65-byte passphrases, and 50 with U+1D11E. [String-to-key tests](../PinnedCryptoStringToKeyTests.cs) |
| `crypto` | `TestAes256CtsHmacSha196_StringToKey` | 7 | PBKDF2 and final key for the same seven inputs with the AES-256 profile. [String-to-key tests](../PinnedCryptoStringToKeyTests.cs) |
| `crypto` | `TestAes128CtsHmacSha256128_StringToKey` | 1 | Exact prefixed salt bytes and final key with binary RFC salt and 32768 iterations. [String-to-key tests](../PinnedCryptoStringToKeyTests.cs) |
| `crypto` | `TestAes256CtsHmacSha384192_StringToKey` | 1 | AES-256-SHA384 prefix and 32-byte final key with the same binary salt and iteration count. [String-to-key tests](../PinnedCryptoStringToKeyTests.cs) |
| `crypto` | `TestAes128CtsHmacSha256128_DeriveKey` | 3 | Exact Kc, Ke and Ki with key usage 2. [AES-SHA2 tests](../PinnedAesSha2Tests.cs) |
| `crypto` | `TestAes256CtsHmacSha384192_DeriveKey` | 3 | Exact Kc, Ke and Ki with key usage 2, including 32-byte Ke and 24-byte Kc and Ki. [AES-SHA2 tests](../PinnedAesSha2Tests.cs) |
| `crypto` | `TestAes128CtsHmacSha256128_VerifyIntegrity` | 1 | Published checksum for bytes 0 through 20 with key usage 2, plus `VerifyChecksum`. [AES-SHA2 tests](../PinnedAesSha2Tests.cs) |
| `crypto` | `TestAes256CtsHmacSha384192_VerifyIntegrity` | 1 | Published checksum for the same bytes and key usage with the AES-256-SHA384 profile, plus `VerifyChecksum`. [AES-SHA2 tests](../PinnedAesSha2Tests.cs) |
| `crypto` | `TestAes128CtsHmacSha256128_Cypto` | 4 | Raw AES encrypt and decrypt, integrity verification of published ciphertext through `Decrypt`, randomized message round trip, exact HMAC and complete ciphertext with each published confounder. Payload lengths are 0, 6, 16 and 21 bytes. [AES-SHA2 tests](../PinnedAesSha2Tests.cs) |
| `crypto` | `TestAes256CtsHmacSha384192_Cypto` | 4 | The same assertions at all four payload lengths with AES-256-SHA384 confounders and expected bytes. [AES-SHA2 tests](../PinnedAesSha2Tests.cs) |
| `crypto` | `TestDes3CbcSha1Kd_DR_DK` | 9 | DR and DK bytes for each base key and label. The labels end in `55`, end in `aa` or spell `kerberos`. [RFC 3961 tests](../PinnedRfc3961Tests.cs) |
| `crypto` | `TestDes3CbcSha1Kd_StringToKey` | 5 | Key bytes for the three ASCII rows, the U+00DF row with a Unicode salt and the U+1D11E row. [String-to-key tests](../PinnedCryptoStringToKeyTests.cs) |
| `crypto/rfc3961` | `TestFixWeakKey` | 16 | Four weak keys, eleven semi-weak keys and the non-weak control. Each eight-byte subkey is mapped back to its seven-byte seed and checked through `RandomToKey` in all three subkey positions. [RFC 3961 tests](../PinnedRfc3961Tests.cs) |
| `crypto/rfc3961` | `Test_nfold` | 7 | Exact output through both `NFold` and `NFoldBits` for all published inputs and their respective lengths of 64, 56, 64, 168, 192, 168 and 168 bits. [RFC 3961 tests](../PinnedRfc3961Tests.cs) |
| `crypto/rfc4757` | `TestStringToKey` | 1 | Exact RC4-HMAC key for `foo`. [Profile tests](../PinnedCryptoTests.cs) |

The managed checks also verify all six encryption profile sizes and signed checksum identifiers, including RC4-HMAC's `-138` and the AES-256-SHA384 profile's 24-byte reported size and 32-byte encryption key. Separate assertions check iteration parameter parsing with the high bit set and formatting of the maximum unsigned wire value. [Profile tests](../PinnedCryptoTests.cs)

The existing cryptographic outputs matched every published vector. The tests access the explicit-confounder path as an internal to exercise the implementation used by randomized message encryption. The RFC 8009 keys are checked through the public byte-salt method.

Six RFC 3962 appendix B vectors verify raw AES ciphertext and next IV across partial and exact block boundaries. The 24 pinned Go fixture rows verify authenticated ciphertext, checksum and next IV for all six built-ins with a deterministic confounder. The message tests also check randomized envelope encryption, tag tampering, wrong usage and truncated inputs. [RFC 3962 appendix B](https://www.rfc-editor.org/rfc/rfc3962.html#appendix-B) · [Go oracle](profile_oracle.go) · [Fixture](profiles.txt)

An independent AES-GCM implementation in the test assembly exercises the public `IEncryptionType` contract with an unregistered ID. The test covers key generation, opaque string-to-key parameters, the generic derivation and hash helpers, checksums, authenticated envelope round trips and rejection of invalid tags and mismatched identifiers. [Extension tests](../PinnedCryptoExtensionTests.cs)

## Standalone RFC 3961 derivation

All nine published DES3 derivation rows exercise both standalone helpers alongside the existing built-in operations. A synthetic profile in the Go oracle and the NuGet consumer uses a 17-bit cipher block and a 57-bit seed. The input `00ff80` folds to `4ab5`. Three encryptions yield `a10181a20282a3` after truncation, with each full three-byte ciphertext passed into the next call. The checks also cover the initial encryption for a sub-byte seed length, a seed buffer independent of the ciphertext, and transfer of the key buffer from `RandomToKey`. `DeriveKey` calls the profile's own `DeriveRandom` and skips `RandomToKey` on failure. [DES3 assertions](../PinnedRfc3961Tests.cs) · [Go oracle](rfc3961_derivation_oracle.go) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

The Go oracle also checks a first-call error that returns seven zero bytes alongside the error, and a feedback-call error that Go discards while consuming its ciphertext. The consumer verifies that the managed helper propagates the callback exception in either round. An empty ciphertext while the seed still needs bytes also raises an exception in the managed helper.

Run from the pinned Go checkout's `v8/` directory.

```sh
go run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/rfc3961_derivation_oracle.go
```

## N-fold bit counts

The pinned Go implementation uses the requested bit count for the least common multiple and adds chunks of `bits / 8` bytes. The managed suite checks a binary input at aligned and nonaligned lengths, including counts from 1 to 7 that return zero bytes. The NuGet consumer checks that folding `012345` to 64 and 65 bits yields the distinct eight-byte outputs `be072631276b1955` and `60e7e8a1c2b5f3c0`. It also checks the managed exceptions for empty input and nonpositive lengths. [Pinned Go implementation](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/rfc3961/nfold.go) · [Managed assertions](../PinnedRfc3961Tests.cs) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

A separate comparison against the pinned module checked the packaged API on 4,096 random inputs of 1 to 24 bytes and requested lengths of 1 to 257 bits using Go's `math/rand` with seed `3961`. It also checked the seven published examples and 13 boundary cases. All 4,116 bit-count results matched Go, and both managed methods matched on the 547 byte-aligned cases.

## Standalone checksum verification

Both published RFC 8009 sample checksums passed the raw and typed managed verifiers. The pinned Go oracle also records both constructions for three synthetic cases. RC4-HMAC produced different common and profile-specific tags. An external profile used SHA-512 for its common HMAC and SHA-256 for its profile checksum. Its cases cover binary data with a high-bit usage, and an empty message with a derived key longer than the HMAC block size. Both implementations verified the corresponding tags and rejected tags from the other construction. The managed tests also cover sliced input, a modified message, a truncated checksum and an invalid AES-SHA1 key. The external NuGet consumer verifies the raw overload with the RFC AES-128 vector and the long-key custom profile case. [RFC 8009 Appendix A](https://www.rfc-editor.org/rfc/rfc8009.html#appendix-A) · [Go oracle](profile_oracle.go) · [Fixture](profile-checksums.txt) · [Managed assertions](../PinnedCryptoExtensionTests.cs) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

When custom key derivation fails, the Go helper compares the empty result with the supplied checksum. The managed verifier returns `false` even for an empty checksum in this case.

On Linux x64, the fixture replay matched with Go 1.22.2. All twelve offline Release executables passed with .NET SDK 10.0.114. The Release packaging verifier passed for seven packages, three fresh-feed consumers and both host layouts. [Packaging verifier](../../packaging/verify.py)

From the pinned upstream `v8` module, regenerate the vectors and compare them with the committed fixture.

```sh
go run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/profile_oracle.go checksums \
  | diff -u /path/to/smb/tests/Kerberos.Tests/Reference/profile-checksums.txt -
```

## Streaming hash factory

The Go oracle invokes `EType.GetHashFunc` for all six built-ins. It interleaves writes into two instances from each factory and records both full digests and the empty digest after reset. The managed suite compares those digests, checks that reset discards pending input, and checks reuse and empty input on a fresh instance. The NuGet consumer checks an external profile that supplies its own SHA-512 factory. [Go oracle](profile_oracle.go) · [Fixture](profile-hashes.txt) · [Managed assertions](../PinnedCryptoTests.cs) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

From the pinned upstream `v8` module, regenerate the vectors and compare them with the committed fixture.

```sh
go run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/profile_oracle.go hashes \
  | diff -u /path/to/smb/tests/Kerberos.Tests/Reference/profile-hashes.txt -
```

## Standalone profile salt bytes

The Go oracle calls the public `EType.StringToKey` contract on all six profiles with a synthetic password. It records 22 results for UTF-8 with an embedded NUL, invalid UTF-8 with embedded NULs, and an empty salt, including four results with explicit AES iteration parameters. The managed suite compares the concrete and interface byte methods with those outputs and checks text calls for the UTF-8 and empty salts. The independent NuGet consumer verifies the typed key helper, rejection by an existing text-only custom profile, and exact forwarding of a sliced binary salt to an opted-in custom profile. [Go oracle](profile_oracle.go) · [Fixture](profile-salts.txt) · [Managed assertions](../PinnedCryptoStringToKeyTests.cs) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

From the pinned upstream `v8` module, regenerate the vectors and compare them with the committed fixture.

```sh
go run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/profile_oracle.go salts \
  | diff -u /path/to/smb/tests/Kerberos.Tests/Reference/profile-salts.txt -
```

## Standalone RFC 8009 string-to-key

The Go oracle checks both RFC 8009 Appendix A base keys and synthetic cases with unprefixed binary salts, an empty salt, and zero and negative iteration counts. It also checks an external profile that supplies a SHA-512 factory, a 73-byte reported size, and distinct `RandomToKey` and `DeriveKey` callbacks. The same profile under enctype 20 produces a 32-byte PBKDF2 seed. The cases verify callback order, derive-key error propagation, malformed parameters and explicit salt prefixing with arbitrary name bytes. The packaged consumer replays the oracle's outputs and checks the managed overflow for iteration counts above `Int32.MaxValue`. [RFC 8009 Appendix A](https://www.rfc-editor.org/rfc/rfc8009.html#appendix-A) · [Go oracle](rfc8009_string_to_key_oracle.go) · [Fixture](rfc8009-string-to-key.txt) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

From the pinned upstream `v8` module, regenerate the vectors and compare them with the committed fixture.

```sh
go run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/rfc8009_string_to_key_oracle.go \
  | diff -u /path/to/smb/tests/Kerberos.Tests/Reference/rfc8009-string-to-key.txt -
```

## Standalone password key derivation

The Go oracle calls the public `crypto.GetKeyFromPassword` with synthetic passwords, the principal `alice/service`, the realm `PA.TËST` and 38 PA-DATA cases. The fixture records the inputs, selected profile, key label, exact key bytes and upstream errors. The packaged C# consumer checks those results across all six profiles, including binary salt, absent and empty salt, initial and explicit parameters, profile changes, input ordering and failures. It also checks managed errors for empty enctype-info lists and a PBKDF2 count above `Int32.MaxValue`. [Go oracle](password_key_oracle.go) · [Fixture](password-keys.txt) · [Package consumer](../../packaging/KerberosConsumer.cs)

From the pinned upstream `v8` module, regenerate the vectors and compare them with the committed fixture.

```sh
go run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/password_key_oracle.go \
  | diff -u /path/to/smb/tests/Kerberos.Tests/Reference/password-keys.txt -
```

From the SMB repository root, run the standalone NuGet consumer with `python3 tests/packaging/verify.py`.

## Verification

The Release build and all nine offline managed suites passed on Linux x64 with .NET SDK 10.0.114. The archived upstream module passed 12 tests in `crypto`, two in `crypto/rfc3961` and one in `crypto/rfc4757` with Go 1.22.2.

```sh
dotnet run --project tests/Kerberos.Tests -c Release
```

From the pinned upstream `v8` module, run the following.

```sh
INTEGRATION=0 TESTAD=0 TESTPRIVILEGED=0 \
  go test -mod=readonly -count=1 ./crypto ./crypto/rfc3961 ./crypto/rfc4757
```
