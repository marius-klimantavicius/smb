# Standalone Kerberos crypto primitives

This audit compares the common checksum, RFC 8009 and RFC 3961 helpers in gokrb5 v8.4.4 at `47cd2e7744531465a983bf457bac38e6ad8f4684` with `KerberosCryptography` and `IEncryptionType`. [Symbol map](symbols.tsv) · [Managed primitives](../../src/Kerberos/KerberosCryptography.cs) · [Profile contract](../../src/Kerberos/IEncryptionType.cs) · [Go RFC 8009](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/rfc8009) · [Go RFC 3961](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/rfc3961)

## Password key derivation from PA-DATA

`KerberosCryptography.GetKeyFromPassword(password, principal, realm, initialType, preauthenticationData)` maps to `crypto.GetKeyFromPassword`. It returns a tuple with the key labeled with `initialType`, the profile that derived the key, and an error field. A null or empty PA-DATA list uses the initial profile's default parameters and the realm followed by the principal components as salt. [Pinned Go function](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/crypto.go#L71) · [Managed implementation](../../src/Kerberos/KerberosCryptography.cs)

The method processes `PA-PW-SALT`, `PA-ETYPE-INFO` and `PA-ETYPE-INFO2` in caller order. Each recognized item replaces the salt with its raw bytes. An empty final salt uses the principal-derived salt. An enctype-info item uses its first entry. A first-entry enctype different from the initial enctype selects a profile. A later entry naming the initial enctype leaves the current profile in place. Exactly four parameter bytes in `PA-ETYPE-INFO2` replace the initial or most recently supplied parameters.

Failures return a null key. An unsupported enctype returns a null profile and a `KerberosException` with `EncryptionTypeUnsupported`. A malformed enctype-info value or failed derivation returns the profile selected before that failure and an exception describing it. The typed codecs require DER, and an empty enctype-info list returns `AsnContentException` where the Go function indexes past the end. The BCL PBKDF2 count must fit `Int32`. [Typed enctype-info codecs](../../src/Kerberos/EncryptionTypeInfo.cs) · [Verification](../../tests/Kerberos.Tests/Reference/crypto-vectors.md#standalone-password-key-derivation)

## Profile string-to-key

Go's `EType.StringToKey` accepts arbitrary salt bytes in a Go string. Both AES-SHA1 profiles pass them to PBKDF2. AES-SHA2 prefixes the enctype name and a NUL byte. Triple DES appends the salt to the password bytes. RC4-HMAC ignores the salt and parameters. The matching standalone entry point is `IEncryptionType.StringToKeyWithSaltBytes`, also available directly on `EncryptionProfile` and through `KerberosCryptography.StringToKeyWithSaltBytes` when a typed key is needed. The byte entry point uses the same derivation as the managed PA-DATA path. An empty salt is passed to the profile as supplied. The PA-DATA helper applies a principal-derived fallback when its selected salt is empty. [Pinned Go interface](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/etype/etype.go#L13) · [Managed profiles](../../src/Kerberos/KerberosCryptography.cs) · [Verification](../../tests/Kerberos.Tests/Reference/crypto-vectors.md#standalone-profile-salt-bytes)

## Common checksum verification

`KerberosCryptography.VerifyChecksum(profile, key, data, checksum, usage)` is the raw-span counterpart to `crypto/common.VerifyChecksum`. It recomputes the tag through the common `GetChecksumHash` helper and compares bytes in fixed time. The helper derives a key with the big-endian usage followed by `0x99`, computes HMAC over the supplied data, and truncates it to `profile.IntegrityBits / 8`. For an application-defined profile it uses `GetHashFunc()`. Standard hash types supply enough information to infer their HMAC block size. A profile that returns a different hash type supplies the size via `HmacBlockSize`. [Pinned Go helper](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/common/common.go#L70-L98) · [Managed profile contract](../../src/Kerberos/IEncryptionType.cs) · [Managed implementation](../../src/Kerberos/KerberosCryptography.cs)

The `IEncryptionType.VerifyChecksum` method and the typed `KerberosCryptography.VerifyChecksum` overloads use the profile-specific checksum, including RC4-HMAC's signature-key construction. The raw verifier returns `false` when the checksum computation throws a `KerberosException` or `CryptographicException`. Go discards a derivation error and can accept an empty supplied checksum in that case. Published AES-SHA2 checksums, a synthetic RC4 key and an external profile with a SHA-512 factory and separate SHA-256 checksum all passed the managed comparison. [Verification](../../tests/Kerberos.Tests/Reference/crypto-vectors.md#standalone-checksum-verification)

## RFC 8009

| Go export | Managed correspondence |
| --- | --- |
| `KDF_HMAC_SHA2` | `KerberosCryptography.Sha2KdfBits(profile, key, label, context, keyBits)` encodes the caller's bit count in the HMAC input and returns `keyBits / 8` whole bytes, as Go does. An empty context represents the omitted context. `Sha2Kdf` takes a byte count. |
| `GetIntegityHash` | `KerberosCryptography.GetIntegrityHash(profile, key, iv, ciphertext, usage)` already accepts both byte sequences directly and hashes `iv` followed by `ciphertext` with the usage-derived integrity key. |
| `VerifyIntegrity` | `KerberosCryptography.VerifyRfc8009Integrity(profile, key, ciphertext, usage)` takes the trailing tag from `ciphertext` and checks it over the remaining bytes prefixed by the zero IV. The IV length comes from `profile.ConfounderSize`, matching Go. The HMAC operates on any supplied body length, including an empty body, and accepts keys of any length supported by the profile's derivation. |
| `EncryptData`, `DecryptData` | `profile.EncryptData(key, data)` and `profile.DecryptData(key, data)` use the zero initial IV. Encryption returns the next IV and raw ciphertext. |
| `EncryptMessage`, `DecryptMessage` | `profile.EncryptMessage(key, message, usage)` returns the next IV and authenticated ciphertext. `profile.DecryptMessage(key, ciphertext, usage)` returns the message. The built-in profiles reject a zero usage on message encryption. |
| `DeriveKey`, `DeriveRandom` | `profile.DeriveKey(key, label)` and `profile.DeriveRandom(key, label)` implement the built-in Go profile outputs. The pinned `DeriveRandom` requests the digest's byte count as a bit count, which yields 4 bytes for SHA-256 and 6 bytes for SHA-384. Use `Sha2KdfBits` with `prf`, the caller's context and 256 or 384 bits for the full RFC PRF. |
| `GetSaltP` | `KerberosCryptography.Sha2Salt(profile, salt)` uses the profile name. For an arbitrary name, concatenate the name, `"\0"` and the salt. |
| `RandomToKey` | Reuse the supplied bytes for Go's identity operation or call the built-in profile's `RandomToKey` to obtain a copy. |
| `S2KparamsToItertions` | `KerberosCryptography.TryParseSha2IterationParameters(parameters, out iterations)` reads eight hex digits as an unsigned count and returns `false` with 32768 for malformed input. `ParseIterationParameters` exposes the throwing parser. |
| `StringToPBKDF2`, `StringToKeyIter`, `StringToKey` | Pass the verbatim salt bytes to `KerberosCryptography.DerivePbkdf2(profile, password, salt, iterations)`. For the final key, pass its output through `profile.RandomToKey` and call `profile.DeriveKey` with the `kerberos` label. Parse the text parameters first when supplied. The profile's higher-level `StringToKey` adds the enctype prefix itself. |

## RFC 3961

| Go export | Managed correspondence |
| --- | --- |
| `VerifyIntegrity` | `KerberosCryptography.VerifyRfc3961Integrity(profile, key, ciphertext, plaintext, usage)` takes the trailing tag from `ciphertext`. It hashes the supplied `plaintext` bytes as-is. The ciphertext prefix is irrelevant and the tag can be passed by itself. |
| `DES3EncryptData`, `DES3DecryptData` | Select `EncryptionType.Des3CbcSha1` and call `profile.EncryptData` or `profile.DecryptData` with the raw key and bytes. Raw encryption zero-pads to the block boundary and returns the next IV and raw ciphertext. |
| `DES3EncryptMessage`, `DES3DecryptMessage` | Use `profile.EncryptMessage` and `profile.DecryptMessage`. Encryption returns the next IV and the authenticated ciphertext. |
| `DES3RandomToKey`, `DES3StringToKey` | Use the DES3 profile's `RandomToKey` with a 21-byte seed and `StringToKey` with the password and salt. If the input holds extra bytes, pass the first 21 bytes to reproduce the Go seed selection. |
| `DeriveKey`, `DeriveRandom` | Use the built-in RFC 3961 profile's derivation operations. The generic Go `DeriveKey` is the composition of `profile.DeriveRandom` and `profile.RandomToKey`. The DR construction folds the label to `profile.CipherBlockBits / 8` bytes and repeatedly calls `profile.EncryptData`, feeding back the ciphertext until it has `profile.KeySeedBits / 8` output bytes. |
| `Nfold` | `KerberosCryptography.NFoldBits(input, outputBits)` uses the requested bit count in the least common multiple and returns `outputBits / 8` whole bytes, matching Go. Counts from 1 to 7 return an empty array. Empty input throws `ArgumentException` and nonpositive counts throw `ArgumentOutOfRangeException`. `NFold(input, outputLength)` takes a byte count. |
| `PseudoRandom` | `KerberosCryptography.PseudoRandom(profile, key, input)` accepts the caller's profile. |
| `RandomToKey` | Reuse the supplied bytes for Go's identity operation. Use `DES3RandomToKey`'s managed correspondence for a DES3 seed. |

Both standalone verifiers take the key and usage supplied by the caller, compare tags in constant time and return `false` when the input is shorter than a tag or key derivation raises a Kerberos or cryptographic error. `IEncryptionType.VerifyIntegrity` on the built-in profiles also checks the complete message's layout and protocol key size. [Managed implementation](../../src/Kerberos/KerberosCryptography.cs)

## Verification

The managed reference suite checks both RFC 8009 Appendix A PRF outputs, all eight published AES-SHA2 integrity tags and synthetic Go comparisons for non-byte-aligned KDF lengths, an explicit IV, short encrypted bodies and the RFC 3961 trailing-tag contract. The RFC 3961 integrity test uses the base key and usage from Appendix A.3 with independent synthetic plaintext. The external C# consumer exercises the public methods through the packaged `Kerberos` assembly. [RFC 8009 Appendix A](https://www.rfc-editor.org/rfc/rfc8009.html#appendix-A) · [RFC 3961 Appendix A.3](https://www.rfc-editor.org/rfc/rfc3961.html#appendix-A.3) · [Managed reference tests](../../tests/Kerberos.Tests/Reference/crypto-vectors.md) · [Package consumer](../../tests/packaging/KerberosConsumer.cs)
