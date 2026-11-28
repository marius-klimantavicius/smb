# gokrb5 v8.4.4 types audit

The Go AST inventory at pin `47cd2e7744531465a983bf457bac38e6ad8f4684` covers eight production files, 25 types, 41 fields, 30 receiver methods and 17 package functions. The table includes fields exposed through defined types such as `PAEncTimestamp`. Managed comparisons use the standalone `Smb.Kerberos` API with pinned MIT vectors and synthetic inputs. [Pinned Go source](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/types)

## Export mapping and current coverage

Managed records expose their properties through constructors and init accessors. `with` and constructor arguments serve the Go assignment patterns. Defined slice types map to lists. Use the explicit `Matches` and list comparison methods for protocol equality. Existing coverage includes [host addresses](../HostAddressTests.cs), [flags](../KerberosFlagTests.cs), [authenticator generation](../AuthenticatorGenerationTests.cs), [KDC preauthentication](../KdcPreauthenticationTests.cs), and [standalone model round trips](../MessageRoundTripTests.cs).

| Go exports | Standalone managed mapping and checks |
| --- | --- |
| `PrincipalName.NameType, NameString`, `NewPrincipalName`, `ParseSPNString`, `GetSalt, Equal, PrincipalNameString` | `PrincipalName.Type, Components`, constructor, `Parse`, `GetSalt, Matches, ToString`. The probe confirms last-@ splitting, empty slash components, type-independent ordinal equality, case sensitivity, salt concatenation and byte-identical DER. Existing authenticator and cache tests also inspect parsed names. |
| `NewKrbFlags`, `SetFlag, SetFlags, UnsetFlag, UnsetFlags, IsFlagSet` | `default(KerberosFlags)`, `With(index, true)`, `SetFlags(indices)`, `With(index, false)`, `UnsetFlags(indices)`, and `IsSet`, respectively. The batch methods accept spans and return the edited value. The NuGet consumer matches pinned Go for default, extended, repeated and empty edits, and checks that an invalid index leaves the input intact. [Go oracle](kerberos_flags_oracle.go) · [Fixtures](kerberos-flag-batches.txt) · [Package consumer](../../packaging/KerberosConsumer.cs) |
| `HostAddress.AddrType, Address`, `GetHostAddress`, `HostAddress.GetAddress, Equal` | `HostAddress.Type, Address`, `Parse`, `GetAddressBytes, GetAddress, Matches`. Fixtures cover IP literal parsing, standalone DER and protocol equality. For a legacy OCTET STRING, `GetAddressBytes` matches the bytes of Go's string, including `00 ff`. `GetAddress` retains the UTF-8 text view. |
| `HostAddresses`, `LocalHostAddresses`, `HostAddressFromNetIP, HostAddressesFromNetIPs, HostAddressesContains, HostAddressesEqual`, `HostAddresses.Contains, Equal` | `IReadOnlyList<HostAddress>` with `HostAddress.DecodeSequence, EncodeSequence, GetLocalAddresses, FromIpAddress, FromIpAddresses, Contains, ListsMatch`. Null and empty lists both encode as `3000`. Fixtures match Go DER for one IPv4 address, one IPv6 address and a mixed list with duplicates and legacy addresses. The KDC request and encrypted reply codecs share the same list reader and writer. Existing checks cover reordered values, type-sensitive membership and conversion of detected interfaces. |
| `EncryptedData.EType, KVNO, Cipher`, `Marshal, Unmarshal`, and `PAEncTimestamp.EType, KVNO, Cipher, Unmarshal` | `EncryptedData.Type, KeyVersion, Cipher`, `Encode, Decode`. Standalone PA-ENC-TIMESTAMP DER matches. The legacy signed KVNO encodings map to unsigned `KeyVersion` values 4294967295 and 4278190080. Re-encoding preserves each original negative INTEGER. |
| `EncryptionKey.KeyType, KeyValue, Unmarshal`, `GenerateEncryptionKey` | `EncryptionKey.Type, Value, Decode` and `Generate(profile)`. `Generate(type)` selects a built-in profile. Both runtimes draw random bytes at the profile's reported size. Authenticator and reply-part fixture round trips cover embedded key DER. |
| `Checksum.CksumType, Checksum, Unmarshal` and `PAReqEncPARep.ChksumType, Chksum, Unmarshal` | Both use `KerberosChecksum.Type, Value, Decode`. The probe round trips standalone PA-REQ-ENC-PA-REP checksum DER. |
| `Authenticator.AVNO, CRealm, CName, Cksum, Cusec, CTime, SubKey, SeqNumber, AuthorizationData`, `Marshal, Unmarshal, GenerateSeqNumberAndSubKey`, `NewAuthenticator` | `KerberosAuthenticator.Version, Realm, Client, Checksum, Microseconds, Time, Subkey, SequenceNumber, AuthorizationData`, `Encode, Decode, GenerateSeqNumberAndSubKey, Create`. The existing DER and generation fixtures cover typical values, a fixed clock, sequence range and the caller's key type and size. Generation returns an edited copy. |
| `AuthorizationData.Unmarshal`, `AuthorizationDataEntry.ADType, ADData, Unmarshal`, `ADIfRelevant`, `ADMandatoryForKDC` | `AuthorizationData.Type, Data, Encode, DecodeEntry` for standalone entries and `AuthorizationData.Decode, EncodeSequence` for lists. Both specialized lists have identical inner DER. The outer authorization entry's type identifies the meaning. |
| `ADKDCIssued.ADChecksum, IRealm, Isname, Elements, Unmarshal`, `ADAndOr.ConditionCount, Elements` | `KdcIssuedAuthorizationData.Checksum, IssuerRealm, Issuer, Entries, Encode, Decode` and `ConditionalAuthorizationData.ConditionCount, Entries, Encode, Decode`. The managed codecs preserve the supplied values and entry order. Go uses the generic ASN.1 codec for `ADAndOr`. |
| `PAData.PADataType, PADataValue, Unmarshal`, `PADataSequence.Unmarshal, Contains`, `MethodData` | `PreauthenticationData.Type, Value, Decode`, `DecodeSequence` and `ContainsType(sequence, type)`. KDC fixtures cover absent, empty and populated lists. The probe matches standalone item, PA-DATA sequence and METHOD-DATA DER. |
| `PAEncTSEnc.PATimestamp, PAUSec, Unmarshal`, `GetPAEncTSEncAsnMarshalled` | `PreauthenticationTimestamp.Time`, `Microseconds`, `Decode`, and `Create(clock).Encode()`. The client uses the same codec. `Create` retains the sampled UTC instant and omits a computed zero as the Go helper does. The decoder preserves an explicit zero separately from an absent value, and the encoder writes whole-second UTC time. See the [timestamp checks](../PreauthenticationTimestampTests.cs). |
| `ETypeInfo.Unmarshal`, `ETypeInfoEntry.EType, Salt, Unmarshal`, `PAData.GetETypeInfo` | `EncryptionTypeInfoEntry.Type, Salt, SaltText` with standalone `Decode, Encode, DecodeSequence, EncodeSequence`. `Salt` contains the optional OCTET STRING bytes. `PreauthenticationData.GetETypeInfo()` returns the typed entries. `DecodeEncryptionTypes()` at type 11 exposes them through `EncryptionTypeInfo.SaltBytes` alongside the existing `Salt` text view. |
| `ETypeInfo2.Unmarshal`, `ETypeInfo2Entry.EType, Salt, S2KParams, Unmarshal`, `PAData.GetETypeInfo2` | `EncryptionTypeInfo2Entry.Type, Salt, SaltBytes, Parameters` with standalone `Decode, Encode, DecodeSequence, EncodeSequence`. `Salt` projects the optional GeneralString as UTF-8 text. The typed codec reuses its original bytes until the salt is replaced. `PreauthenticationData.GetETypeInfo2()` returns the typed entries. `DecodeEncryptionTypes()` at type 19 also exposes `SaltBytes` and `Parameters`, with `Iterations = 4096` for `00 00 10 00`. |
| `TypedData.DataType, DataValue`, `TypedDataSequence.Unmarshal` | `KerberosTypedData.Type, Data, DecodeSequence`. The existing `typed-data.hex` round trip and a synthetic sequence confirm that absent, empty and populated OCTET STRING values retain their representation. |

The NuGet consumer compares generated key types and lengths with pinned Go for all six built-ins and a caller-defined profile. The caller-defined profile also records zero `RandomToKey` calls for standalone generation. The consumer verifies one call when generating a protocol key with that profile. [Go oracle](encryption_key_generation_oracle.go) · [Fixture](encryption-key-generation.txt) · [Package consumer](../../packaging/KerberosConsumer.cs)

## Pinned test replay

All 27 Go cases passed with Go 1.22.2, and their exact inputs passed the managed Release runner with .NET SDK 10.0.114. The cases use local data throughout. The options named `Empty` and `NULL` use identical DER with the authenticator optional fields omitted. The standalone synthetic checks below also exercise an explicitly empty authorization-data sequence. [Pinned vectors](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/test/testdata/test_vectors.go) [Managed replay](../UpstreamProtocolTypeTests.cs) [Additional MIT vectors](types-upstream.txt)

| Go case | Managed check |
| --- | --- |
| `TestUnmarshalAuthenticator` | Version, realm, principal type and components, checksum type and bytes, microseconds, time, subkey type and bytes, sequence number and both authorization entries. |
| `TestUnmarshalAuthenticator_optionalsempty` | Version, realm, principal, microseconds and time, with null checksum and subkey, zero sequence number and absent authorization data. |
| `TestUnmarshalAuthenticator_optionalsNULL` | Same fields and absence checks on the pinned `NULL` vector. |
| `TestMarshalAuthenticator` | Exact DER after decode and encode. |
| `TestUnmarshalAuthorizationData` | Both entries have type AD-IF-RELEVANT and payload `foobar`. |
| `TestUnmarshalAuthorizationData_kdcissued` | Checksum type and bytes, issuer realm, issuer principal type and components, and both authorization entries. |
| `TestUnmarshalEncryptedData` | Enctype 0, KVNO 5 and original cipher bytes. |
| `TestUnmarshalEncryptedData_MSBsetkvno` | Enctype and cipher, bit-preserving managed KVNO 4278190080 corresponding to Go's -16777216, and exact DER. |
| `TestUnmarshalEncryptedData_kvno_neg1` | Enctype and cipher, bit-preserving managed KVNO 4294967295 corresponding to Go's -1, and exact DER. |
| `TestUnmarshalEncryptionKey` | Standalone key type 1 and bytes `12345678`. |
| `TestMarshalEncryptedData` | Exact DER for the ordinary KVNO 5 vector. |
| `TestGetHostAddress` | Type and raw bytes for both IPv4 inputs and the bracketed IPv6 input, all with port 1234. |
| `TestKerberosFlags_SetFlag` | Exact bytes after setting Forwardable and RenewableOK. |
| `TestKerberosFlags_UnsetFlag` | Exact bytes after clearing RenewableOK. |
| `TestKerberosFlags_IsFlagSet` | Forwardable and RenewableOK are set and Proxiable is clear. |
| `TestUnmarshalPADataSequence` | Two PA-SAM-RESPONSE entries with the original payload bytes. |
| `TestUnmarshalPADataSequence_empty` | Zero entries from `3000`. |
| `TestUnmarshalPAEncTSEnc` | Original UTC instant, 123456 microseconds and exact DER. |
| `TestUnmarshalPAEncTSEnc_nousec` | Same instant, omitted microseconds represented by null, and exact DER. |
| `TestUnmarshalETypeInfo` | Three ordered enctype IDs and raw salts, including the omitted salt at index 1. |
| `TestUnmarshalETypeInfo_only1` | Singleton enctype 0 and raw salt. |
| `TestUnmarshalETypeInfo_noinfo` | Zero entries from `3000`. |
| `TestUnmarshalETypeInfo2` | Three ordered enctype IDs, text salts including the omitted salt, and every S2K parameter byte. |
| `TestUnmarshalETypeInfo2_only1` | Singleton enctype 0, text salt and parameter bytes. |
| `TestPrincipalName_GetSalt` | Realm and both principal components concatenate to the pinned salt. |
| `TestParseSPNString` | Name type, components and realm for qualified and unqualified multi-component names and the qualified single-component name. |
| `TestUnmarshalTypedData` | Both entries' type and original payload bytes. |

## Reproduction

Run from the repository root with Go and the .NET 10 SDK. The existing reference suite consumes the checked-in vectors, including the large and signed KVNOs.

```sh
audit=$(mktemp -d)
git clone --quiet --depth 1 --branch v8.4.4 https://github.com/jcmturner/gokrb5.git "$audit/gokrb5"
sed 's@v8/messages@v8/types@g' tests/Kerberos.Tests/Reference/messages_api_inventory.go > "$audit/inventory.go"
go run "$audit/inventory.go" "$audit/gokrb5" | cut -f1 | sort | uniq -c
go -C "$audit/gokrb5/v8" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/preauthentication_timestamp_oracle.go" | diff -u tests/Kerberos.Tests/Reference/preauthentication-timestamp.txt -
GOTOOLCHAIN=go1.22.2 go -C "$audit/gokrb5/v8" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/as_exchange_salts_oracle.go" | diff -u tests/Kerberos.Tests/Reference/as-exchange-salts.txt -
GOTOOLCHAIN=go1.22.2 go -C "$audit/gokrb5/v8" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/authorization_data_oracle.go" | diff -u tests/Kerberos.Tests/Reference/authorization-data.txt -
GOTOOLCHAIN=go1.22.2 go -C "$audit/gokrb5/v8" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/encryption_key_generation_oracle.go" | diff -u tests/Kerberos.Tests/Reference/encryption-key-generation.txt -
GOTOOLCHAIN=go1.22.2 go -C "$audit/gokrb5/v8" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/kerberos_flags_oracle.go" -batches | diff -u tests/Kerberos.Tests/Reference/kerberos-flag-batches.txt -
GOTOOLCHAIN=go1.26.0 go -C "$audit/gokrb5/v8" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/host_address_oracle.go" | diff -u tests/Kerberos.Tests/Reference/host-addresses.txt -
dotnet run --project tests/Kerberos.Tests/Kerberos.Tests.csproj -c Release
python3 tests/packaging/verify.py
```

For the focused Go checks, use `github.com/jcmturner/gofork/encoding/asn1` and `github.com/jcmturner/gokrb5/v8/types` inside `$audit/gokrb5/v8`. Marshal the inputs below using `asn1.Marshal`, or `Authenticator.Marshal` for the application tag. For a standalone managed check, create a `dotnet new console -f net10.0` project, add a project reference to `src/Kerberos/Kerberos.csproj`, and pass the same DER to the listed methods using `Convert.FromHexString`.

| Go input or operation | Reproducible check |
| --- | --- |
| `ParseSPNString("HTTP//host@alias@EXAMPLE.TEST")` | Name type 1, components `["HTTP", "", "host@alias"]`, realm `EXAMPLE.TEST`, salt `EXAMPLE.TESTHTTPhost@alias`. Equality with type 3 is true and changing `HTTP` to `http` is false. Compare Go DER to `PrincipalName.Parse(input).Name.Encode()`. |
| 37-bit `asn1.BitString` with five zero bytes | Set `0,31,32,36` and clear `31,32`. In managed code call `new KerberosFlags(new byte[5], 37).SetFlags(0, 31, 32, 36).UnsetFlags(31, 32)`. Expect `8000000008` with bit 36 set. DER is `0306038000000008`. |
| `GetHostAddress("[::ffff:192.0.2.1]:kdc")`, `HostAddresses` sequences and legacy OCTET STRINGs | `HostAddress.Parse` returns type 2 and bytes `c0000201`. A list of `192.0.2.2` and `192.0.2.1` equals a second list of two `192.0.2.1` entries under both comparison helpers. Compare `GetAddressBytes()` with Go `%x` on `GetAddress()` for the `00 ff` and `abc` payloads. The managed checks also verify the UTF-8 text view and round-trip both standalone and enclosed lists. [Go oracle](host_address_oracle.go), [fixtures](host-addresses.txt), [managed checks](../HostAddressTests.cs). |
| Authorization data with synthetic entry types `16500` and `16501` | Standalone entries and sequences reproduce Go DER for binary and empty payloads, repeated types, ordered entries and empty sequences. The structured vectors include a zero count, an empty checksum value, and issuer realm and name fields present together, independently or omitted. `IssuerRealm = null` omits the field and `IssuerRealm = ""` writes an explicit empty GeneralString. Go's optional realm string collapses those two forms to the same value on decode, so the oracle marks the realm required to generate the explicit-empty fixture. [Go oracle](authorization_data_oracle.go), [DER fixtures](authorization-data.txt), [managed checks](../AuthorizationDataTests.cs). |
| ETYPE-INFO and ETYPE-INFO2 with ASCII, Unicode, `00 ff`, omitted and empty salts | Standalone entries and sequences reproduce the Go DER, preserving order, repeated enctype IDs and optional parameters. The type 11 salt is an OCTET STRING and the type 19 salt is a GeneralString. Both PA-DATA projections keep `00 ff` in `SaltBytes`. Their UTF-8 text views re-encode those bytes as `00 ef bf bd`. The Go typed `ETypeInfo2Entry.Salt` maps omission and an empty GeneralString to the same zero value, which Go omits on marshal. The oracle requires the field for the empty fixture so the managed codec can verify both wire forms. [Go oracle](etype_info_oracle.go), [DER fixtures](etype-info.txt), [managed checks](../KdcPreauthenticationTests.cs). |
| Password AS exchange and offline AS reply verification | Both use the original ETYPE-INFO and ETYPE-INFO2 salt bytes. The AS reply also supports raw legacy PA-PW-SALT. An omitted salt uses the realm and principal default. An explicitly empty salt supplies zero salt bytes. The pinned Go `GetKeyFromPassword` helper uses the default for either form, so the comparison calls each profile's `StringToKey` directly. RC4 ignores salt. The fixtures store hashes of the synthetic Go keys and exercise authenticated exchanges for all six profiles. [Go oracle](as_exchange_salts_oracle.go), [fixtures](as-exchange-salts.txt), [managed checks](../AsExchangeSaltTests.cs). |
| `PAEncTSEnc` at 2025-01-02 03:04:05 UTC with `PAUSec:123456` | `PreauthenticationTimestamp.Decode(der).Encode()` reproduces `301aa011180f32303235303130323033303430355aa105020301e240`. The Go oracle also covers missing and explicitly encoded zero, a fractional instant supplied with an offset, and submicrosecond rounding on both sides of the Unix epoch. The standalone encrypted envelope with enctype 17, KVNO 4 and cipher `aa` round trips through `EncryptedData` as `300fa003020111a103020104a2030401aa`. |
| `Authenticator` version 5 for `synthetic/user@EXAMPLE.TEST` at 2025-01-02 03:04:05 UTC with 123456 microseconds | `HasAuthorizationData` reports whether tag 8 is present. `AuthorizationData` has a non-null getter. Assign `null` to omit the field or `[]` to emit `a8023000`. The managed codec matches the pinned Go DER before and after round trips for absent, empty and populated sequences. [Go oracle](authenticator_authorization_data_oracle.go), [DER fixtures](authenticator-authorization-data.txt), [managed checks](../AuthenticatorGenerationTests.cs). |
| `TypedDataSequence` entries 42 with omitted data, 43 with `[]byte{}`, and 44 with `[]byte{0xaa}` | `KerberosTypedData.DecodeSequence` returns null, empty and `aa` respectively, and `EncodeSequence` reproduces `301e3005a00302012a3009a00302012ba1020400300aa00302012ca1030401aa`. |

The focused comparisons used Go 1.22.2 and .NET SDK 10.0.114. The upstream `types` tests and the repository's Release reference checks passed. In the isolated `gokrb5:kdc-latest` realm, a synthetic principal that requires preauthentication received a TGT using both password and keytab credentials. The decrypted timestamps from fixed clocks had the same DER as the public encoder, with microseconds absent at a whole second and `123456` at the fractional instant.
