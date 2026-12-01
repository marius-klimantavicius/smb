# Kerberos reference fixtures

The static hex fixtures come from gokrb5 v8.4.4 at commit 47cd2e7744531465a983bf457bac38e6ad8f4684. The upstream license and attribution are in the [project LICENSE](../../../LICENSE). Go's `test/testdata/test_vectors.go` attributes its Kerberos ASN.1 vectors to MIT Kerberos' `src/tests/asn.1/reference_encode.out`. Keytabs and FILE cache are upstream integration-test fixtures for synthetic principals.

The [messages API audit](messages-api.md) maps the public Go message surface and includes commands for regenerating its AST inventory and replaying the wire comparisons.

| Fixture | Upstream source |
| --- | --- |
| `authenticator`, `ticket`, `ap-req`, `ap-rep`, `ap-reply-part` | `test/testdata/test_vectors.go`, the corresponding `MarshaledKRB5*` constants |
| `asn1-lengths.txt`, `asn1-lengths-32.txt` | `asn1_length_oracle.go` invokes both standalone Go helpers using the target's native integer width and small in-memory headers, including a valid application tag 31. |
| `authenticator-generation.txt` | `authenticator_generation_oracle.go` checks the pinned sequence sampling and caller-supplied subkey lengths with Go 1.22.2. It records DER with zero-filled placeholder subkeys. |
| `as-request`, `as-reply`, `tgs-request`, `tgs-reply`, `encrypted-reply-part`, `krb-error` | Same file, `MarshaledKRB5{as_req,as_rep,tgs_req,tgs_rep,enc_kdc_rep_part,error}` |
| `as-reply-testuser1`, `as-reply-testuser1-keytab` | `messages/KDCRep_test.go`, the public `testuser1EType18ASREP` capture and `testuser1EType18Keytab` used by the two AS reply decryption tests. |
| `encrypted-ticket-part`, `encrypted-ticket-part-omitted` | `test/testdata/test_vectors.go`, `MarshaledKRB5enc_tkt_part` and `MarshaledKRB5enc_tkt_partOptionalsNULL`. |
| `krb-errors.txt` | Run `krb_errors_oracle.go` from the pinned Go module and redirect standard output to this fixture. It checks `NewKRBError` against the live UTC clock before fixing the server time for the `Marshal` and `Error` vectors. |
| `kdc-preauthentication.txt` | `kdc_preauthentication_oracle.go` records absent, present-empty and populated PA-DATA across AS and TGS requests, replies and encrypted reply parts. The populated sequence includes an out-of-order repeated type and an empty value. The oracle checks the encrypted entries after pinned Go AS and TGS reply verification, and the managed offline exchange tests compare those entries with the fixture. |
| `preauthentication-timestamp.txt` | `preauthentication_timestamp_oracle.go` records PA-ENC-TS-ENC DER with nonzero, missing and explicit-zero microseconds, and applies the Go helper's UTC construction to fixed clock instants. |
| `ticket-sequence.txt` | `ticket_sequence_oracle.go` records the standalone ASN.1 value and additional tickets embedded in KDC requests, including DER length boundaries. |
| `protected-message-bodies.txt` | `protected_messages_oracle.go` emits the private and safe message vectors, including explicit-zero input for both decoders. |
| `operation-errors.txt` | `operation_error_oracle.go` records pinned Go `krberror` messages before and after repeated `Add` and `Errorf` calls, including the original and wrapped chains. |
| `kerberos-flags.txt` | `kerberos_flags_oracle.go` checks 32-, 33-, 37-, 40-, 64- and 73-bit flag fields with the pinned Go AS-REQ, TGS-REQ, AP-REQ and encrypted KDC reply codecs. Each row contains the model, bit length, flag bytes, original DER and DER after Go clears bit 1 and sets bit 2. |
| `kerberos-flag-batches.txt` | `kerberos_flags_oracle.go -batches` records pinned Go edits on the 32-bit default and 37- and 73-bit values. Each row contains a case name, bit length, initial bytes, ordered set and clear indices, and bytes after each operation. A hyphen marks the default input or an empty batch. |
| `krb-safe`, `krb-priv`, `krb-priv-part`, `krb-cred`, `typed-data` | Same file, `MarshaledKRB5{safe,priv,enc_priv_part,cred,typed_data}` |
| `service-keytab`, `pac-keytab`, `ccache` | Same file, `HTTP_KEYTAB`, `KEYTAB_SYSHTTP_TEST_GOKRB5`, `CCACHE_TEST` |
| `keytab-upstream-user.hex` | `KEYTAB_TESTUSER1_TEST_GOKRB5` from the same file. Its bytes also match `test/testdata/testuser1.testtab`. |
| `keytab-ktutil-user.hex`, `keytab-ktutil-service.hex` | The public `ktutilb64` vectors in the pinned `keytab/keytab_test.go`. |
| `pac`, `pac-logon-ms`, `pac-logon-trust`, `pac-claims-*` | Same file, `MarshaledPAC_AD_WIN2K_PAC` and the corresponding `MarshaledPAC_Kerb_Validation_Info_*` and `MarshaledPAC_ClientClaimsInfo*` constants |
| `pac-authorization-data` | Same file, `MarshaledPAC_AuthorizationData_GOKRB5`, the nested authorization data used by `TestAuthorizationData_GetPACType_GOKRB5TestData`. |
| `pac-data.txt` | `pac_data_oracle.go` records the original encoding for a PAC with two opaque entries and nonzero gap and trailing bytes, a header-only PAC, and a zero-buffer PAC with trailing bytes. It also checks the complete PAC in both public fixtures above. |
| `pac-checksum-input.hex` | `pac_checksum_input_oracle.go` records `ZeroSigData` after processing the published signed PAC, which also appears in the nested authorization-data fixture. |
| `pac-credentials-info.txt` | `pac_credentials_info_oracle.go` records the Go decoder's result phase, unsigned version and enctype, and opaque payload for synthetic type-2 buffers. |
| `kpasswd-request`, `kpasswd-reply`, `kpasswd-change-data` | Same file, `MarshaledKpasswd_Req`, `MarshaledKpasswd_Rep` and `MarshaledChangePasswdData` |
| `enc-data-signed-kvno`, `enc-data-large-kvno` | Same file, `MarshaledKRB5enc_dataKVNONegOne` and `MarshaledKRB5enc_dataMSBSetkvno` |
| `gss-ap-req` | `spnego/krb5Token_test.go`, `KRB5TokenHex` |
| `spnego-neg-token-init`, `spnego-initial` | `spnego/negotiationToken_test.go`, `testNegTokenInit`, and `spnego/spnego_test.go`, `testGSSAPIInit` |
| `gss-mic-*`, `gss-wrap-*` | `gssapi/MICToken_test.go` and `gssapi/wrapToken_test.go`, challenge and reply constants |
| `gss-helpers.txt` | Run `gss_helpers_oracle.go` from the pinned Go module and redirect standard output to this fixture. It records exact mechanism names, empty OID results, legacy bit strings and their DER encodings, and the context flag masks. |
| `profiles.txt`, `profile-operations.txt` | `profile_oracle.go` run against the pinned Go module, with the `operations` argument for the second file. The final field in `profiles.txt` is the authenticated encryption next IV, with `-` for RC4-HMAC's empty IV. |
| `profile-salts.txt` | `profile_oracle.go salts` calls the six public Go profiles with UTF-8, binary and empty salts, and checks explicit iteration parameters for the four AES profiles. |
| `rc4-unicode.txt` | `profile_oracle.go rc4-unicode`, including the upstream behavior for supplementary code points |
| `pac-claims-hpack` | `pac_claims_oracle.go` encodes an upstream uncompressed claims vector using the HPACK path selected by the pinned RPC dependency |
| `pac-device`, `pac-delegation` | `pac_metadata_oracle.py` emits synthetic metadata with Samba's NDR encoder. The pinned Go `pac.DeviceInfo` and `pac.S4UDelegationInfo` decoders also accepted the packets. |
| `pac-ntlm-flag-indices.txt` | `pac_ntlm_flag_indices_oracle.go` reads `pac.NTLMSupCredLMOWF` and `pac.NTLMSupCredNTOWF` from the pinned module. The independent NuGet consumer compares its C# constants with this output. |
| `credentials-gob` | `credentials_oracle.go` emits a Go credential snapshot and can independently decode a managed snapshot |
| `credential-zero-gob.hex` | The result of `Marshal` on a zero-value `credentials.Credentials` in the pinned Go module, as used by `TestCredentials_Marshal`. |
| `credential-session-ids.txt` | `credentials_oracle.go session-ids` emits Go JSON and gob for empty, zero GUID, uppercase UUID and RNG fallback session IDs. Set `KERBEROS_TEST_WRITE_SESSION_ID_GOBS` to an output path and pass it after `session-ids` to verify the managed round trips in Go. |
| `credential-times.txt` | `TZ=UTC credentials_oracle.go times` emits Go gob and JSON for nanosecond identity timestamps with UTC, fractional-hour, and sub-minute offsets. The JSON columns cover the original identity and separate edits to each timestamp. Set `KERBEROS_TEST_WRITE_IDENTITY_TIME_GOBS` to an output path and pass it after `times` to verify all six managed snapshots in Go. |
| `credential-json-*.json` | `credential_json_oracle.go` writes exact `Credentials.JSON` bytes for empty metadata, Unicode and positive offsets, and redacted password and keytab identities with escaped text and negative and UTC offsets. |
| `keytab-json-*.json` | `keytab_json_oracle.go` writes exact redacted `Keytab.JSON` bytes for a new keytab, synthetic entries with Unicode, escaped text and fixed offsets, and the decoded service fixture in UTC. |
| `service-cache-json-*.json` | `service_cache_json_oracle.go` writes exact redacted `client.Cache.JSON` bytes for a new cache, entries with Unicode map keys and fixed offsets, and removal by key. It also captures the service cache section of `Client.Print` after importing the synthetic FILE cache in UTC. |
| `credential-metadata-gob` | `credential_metadata_oracle.go` verifies registered application metadata in Go. Set `KERBEROS_TEST_WRITE_METADATA_GOB` when running the managed checks to write a C#-authored snapshot and a Go-fixture round trip, then pass each output path to the Go oracle. |
| `legacy-formats.txt` | `legacy_formats_oracle.go` generates fixtures and validates them with the pinned Go keytab and FILE cache parsers. It captures Go's noncanonical v1 keytab re-encoding separately. |
| `credential_file_reuse_oracle.go` | Checks repeated in-place decoding, mixed versions, cache metadata, decoded key and ticket ownership, and full and partial writer results using the pinned public synthetic keytab and FILE cache. The oracle prints a pass message and uses fixed labels for failures. |
| `ccache-identity.txt` | `ccache_identity_oracle.go` generates a FILE v4 cache with a multi-component default principal and emits its Go JSON and gob identity snapshots, followed by a gob containing initialized empty maps. Set `KERBEROS_TEST_WRITE_CCACHE_IDENTITY_GOB` to a file path when running the managed checks and pass that path to the oracle to verify the four nil and empty map combinations in Go. |
| `http-cookies.txt` | `http_cookie_oracle.go` emits Gorilla-compatible cookies and can independently decode a managed HTTP session cookie |
| `http-post-form.txt` | Run `http_post_form_oracle.go` from the pinned Go module to record the `Content-Type` and hex body received from `spnego.Client.PostForm` on an unauthenticated loopback server. The `-` marks an empty body. |
| `configuration-default.json`, `configuration-populated.json` | `configuration_oracle.go` emits `config.Config.JSON` from the pinned Go module. The default fixture substitutes portable placeholders for the process account's UID and home directory. The populated fixture loads `configuration-populated.conf`. |
| `configuration-durations.txt` | Run `configuration_durations_oracle.go` from the pinned Go module and redirect standard output to this fixture. It compares direct Go duration assignments with parsed values and emits the three exact duration fields from `config.Config.JSON`. |
| `configuration-errors.txt` | Run `configuration_errors_oracle.go` from the pinned Go module. It compares public parser failures and records the input and diagnostic for each case. |
| `configuration-enctypes.txt` | Run `configuration_enctypes_oracle.go` from the pinned Go module and redirect standard output to this fixture. It records the six enctype name and ID fields from `config.Config.JSON` and normalized AS and TGS request bodies for default, parsed, and caller-edited settings. |
| `configuration-sections.conf`, `configuration-sections.json` | `configuration_oracle.go` captures `config.Config.JSON` for repeated sections and unknown sections. The fixture keeps the earlier default realm and `rdns`, overrides `forwardable`, merges domain mappings with the latest value for `.example.test`, and replaces `OLD.TEST` with `CURRENT.TEST`. A comment-only `[realms]` section shares its line index with `[appdefaults]`, leaving `CURRENT.TEST` available for KDC and password server lookups. |
| `configuration-endpoint-order.conf`, `configuration-endpoint-order.json` | The fixture and exact pre-lookup JSON for repeated realm names and section declarations. Both runners check that the selected realm's public list and JSON follow the reverse of each returned preference order. They also check missing endpoints for a discarded realm and for the selected entries of a duplicate realm. |
| `configuration-replacements.txt` | `configuration_replacements_oracle.go` edits the sections fixture after creating a client. It verifies ordinary endpoint lookups and diagnostics and emits each stage's domain resolution, endpoints, and configuration JSON SHA-256, including all four nil and empty realm-list and domain-map combinations. |
| `client-configuration.txt` | `client_configuration_oracle.go` records `client.IsConfigured` and checks failed `Login` preflight against the same errors. Pass the path to `ccache.hex` to include the cached session cases. |
| `client-print-*.txt`, `client-diagnostics-*.txt` | `client_diagnostics_oracle.go` compares `Client.Print` and `Diagnostics` using `client-diagnostics.conf`, a seeded identity, FILE cache state, a local KDC reply, and local DNS responses. Only the generated password and keytab constructor session IDs are normalized. |

To regenerate the cryptographic oracle, use the pinned Go working tree and Go 1.22.2, where the reference runner can supply deterministic fixture randomness.

```sh
GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run \
  /path/to/smb/tests/Kerberos.Tests/Reference/profile_oracle.go
```

Run the credential file reuse oracle from the pinned module.

```sh
GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly \
  /path/to/smb/tests/Kerberos.Tests/Reference/credential_file_reuse_oracle.go
```

Compare the standalone length helper results from the pinned module. The managed runner selects `asn1-lengths-32.txt` for a 32-bit process and `asn1-lengths.txt` for a 64-bit process. The fixtures cover 13 marshal and 17 read cases on Go 386, and 16 marshal and 17 read cases on Go amd64. Marshaling lengths from `2^24` on 32-bit and `2^56` on 64-bit throws `ArgumentOutOfRangeException` at the Go divide-by-zero boundary. On 32-bit, the managed `long` argument also rejects values outside `Int32` with the same exception. `GetLengthFromAsn` accumulates at native width and returns the signed result as `long`. For example, `84 80 00 00 00` yields `-2147483648` on 32-bit and `2147483648` on 64-bit. Truncated length fields throw `AsnContentException`.

The managed assertions also check the rejected inputs immediately outside the `Int32` range on 32-bit, application tag 31, `EncodeLength` rejecting a negative length, and `ReadLength` rejecting a length greater than `Int32.MaxValue`. Both validating helpers accept `2^24` on either width. [Managed assertions](../KerberosAsnLengthTests.cs)

```sh
GOWORK=off GOTOOLCHAIN=go1.22.2 GOARCH=amd64 go -C /path/to/gokrb5/v8 run -mod=readonly \
  "$PWD/tests/Kerberos.Tests/Reference/asn1_length_oracle.go" \
  | diff -u tests/Kerberos.Tests/Reference/asn1-lengths.txt -
GOWORK=off GOTOOLCHAIN=go1.22.2 GOARCH=386 go -C /path/to/gokrb5/v8 run -mod=readonly \
  "$PWD/tests/Kerberos.Tests/Reference/asn1_length_oracle.go" \
  | diff -u tests/Kerberos.Tests/Reference/asn1-lengths-32.txt -
```

On 2026-11-25, both Go 1.22.2 runs reproduced the checked-in fixtures byte for byte. The full Release Kerberos reference runner passed on Linux x64 with .NET 10.0.14. On Windows Server 2022 build 20348.587, a self-contained `win-x86` Release publish used PE32 x86 CoreCLR 10.0.14 and reported a 32-bit process with all 30 Go 386 cases passing. A focused executable running the same `KerberosAsnLengthTests.Run()` against the published library exited 0. The full Windows x86 runner reached and passed the length checks, then failed at `ConfigurationInputTests` case `timesync-unicode-key`. A `win-x86` publish of `d7bf109` reproduced that configuration failure on the same guest. [Windows fixture and staging procedure](../../../docs/interop/windows-native.md#reproduce-the-recheck)

Go lowercases the Kelvin sign (`U+212A`) to ASCII `k`. Windows x86 NLS leaves it unchanged in `ToLowerInvariant()`, so the parser previously ignored `KDC_TIMESYNC`. The parser applies the Go mapping before validating the setting and preserves the original spelling in the diagnostic. The full Release runner passed on Windows x86 with NLS and invariant globalization and on Linux x64 with ICU and invariant globalization. The full invariant runs used `DOTNET_SYSTEM_GLOBALIZATION_PREDEFINED_CULTURES_ONLY=0` so the formatting tests could construct a named culture. The 38 configuration diagnostic rows matched pinned Go 1.22.2 on amd64 and 386. [Diagnostic fixtures](configuration-errors.txt) · [Managed checks](../ConfigurationInputTests.cs)

Compare the PAC byte snapshots and NTLM flag indices with the pinned module, then run the independent NuGet consumer through the packaging checks.

```sh
GOWORK=off GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly \
  "$PWD/tests/Kerberos.Tests/Reference/pac_data_oracle.go" \
  | diff -u tests/Kerberos.Tests/Reference/pac-data.txt -
GOWORK=off GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly \
  "$PWD/tests/Kerberos.Tests/Reference/pac_ntlm_flag_indices_oracle.go" \
  | diff -u tests/Kerberos.Tests/Reference/pac-ntlm-flag-indices.txt -
python3 tests/packaging/verify.py
```

The Go oracle confirms that mutating the caller's buffer changes `PACType.Data`. The managed runner overwrites the backing array of a sliced input and checks that `KerberosPac.Data` still matches the original bytes. Managed `Decode` throws `FormatException` for a truncated header or directory and for any buffer range past the end of the encoding. The signed fixture checks that `Verify` leaves the exposed encoding intact when it zeroes signatures in its temporary copy. [Go oracle](pac_data_oracle.go) · [Managed assertions](../PacReferenceTests.cs)

Run `configuration_oracle.go` from the same pinned module with no arguments for the default fixture or pass the absolute path to `configuration-populated.conf`, `configuration-sections.conf`, or `configuration-endpoint-order.conf`. Redirect standard output to the corresponding JSON file.

The section tests append each suffix below to `configuration-sections.conf` and parse the result through both managed overloads. Go emits the same JSON as the base fixture for retained realms. Clearing the realms changes the JSON `Realms` property to `null`.

| Suffix (`\n` means a newline, `\t` means a tab) | Realm entries |
| --- | --- |
| `[realms]\n[libdefaults]\n[domain_realm]` | Retained by the adjacent known header at EOF |
| `[realms]\n[plugins]` | Retained by the adjacent unknown header at EOF |
| `[realms]` | Cleared by the final empty section |
| `[realms]\n\n[plugins]` | Cleared by the blank line |
| `[realms]\n \t\n[libdefaults]` | Cleared by the whitespace-only line |
| `[plugins]\n[domain_realm]\n[realms]` | Cleared by the last adjacent header at EOF |

Regenerate the operation error fixtures from the pinned Go module with Go 1.22.2.

```sh
GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run \
  /path/to/smb/tests/Kerberos.Tests/Reference/operation_error_oracle.go \
  > tests/Kerberos.Tests/Reference/operation-errors.txt
```

Regenerate the credential JSON fixtures from the pinned Go module. Pass the absolute path to the reference directory.

```sh
go -C /path/to/gokrb5/v8 run \
  /path/to/smb/tests/Kerberos.Tests/Reference/credential_json_oracle.go \
  /path/to/smb/tests/Kerberos.Tests/Reference
```

Regenerate the keytab JSON fixtures with the same command, using `keytab_json_oracle.go` and setting `TZ=UTC`.

Regenerate the service cache JSON fixtures with the same command, using `service_cache_json_oracle.go`.

Regenerate the client reports with `client_diagnostics_oracle.go`, passing the absolute reference directory and optionally a separate destination directory. The oracle records FILE timestamps in UTC. The managed tests compare those instants using the local UTC offsets at the time of each entry, as Go does when decoding the same FILE cache.

Regenerate the flag fixtures from the pinned Go module.

```sh
go -C /path/to/gokrb5/v8 run \
  /path/to/smb/tests/Kerberos.Tests/Reference/kerberos_flags_oracle.go \
  > tests/Kerberos.Tests/Reference/kerberos-flags.txt
go -C /path/to/gokrb5/v8 run \
  /path/to/smb/tests/Kerberos.Tests/Reference/kerberos_flags_oracle.go -batches \
  > tests/Kerberos.Tests/Reference/kerberos-flag-batches.txt
```

Check configured endpoint ordering against the pinned Go module.

```sh
go -C /path/to/gokrb5/v8 run \
  /path/to/smb/tests/Kerberos.Tests/Reference/configuration_endpoint_order_oracle.go \
  /path/to/smb/tests/Kerberos.Tests/Reference/configuration-endpoint-order.conf
```

Run the offline checks from the repository root.

```sh
dotnet run --project tests/Kerberos.Tests --configuration Release
```

The optional native FILE checks use `KERBEROS_TEST_NATIVE_FILES` pointing to a private temporary directory with three files. In a disposable `kdc-latest` container from the [pinned MIT fixtures](../../../docs/upstream-baseline.md#fixture-identifiers-and-logs), use a private `KRB5_CONFIG` and explicit `KRB5CCNAME=FILE:…` paths for the public fixture user `testuser1@TEST.GOKRB5`.

| Test input | Native fixture setup |
| --- | --- |
| `native-user.keytab` | In `ktutil`, add password entries with KVNO 2 for AES-256 and then AES-128 CTS HMAC SHA-1, using the upstream fixture password. Write the new keytab with `wkt`. |
| `tgt.ccache` | Run `kinit -k -t` with the new keytab and confirm the TGT with `klist -s`. |
| `service.ccache` | Run password `kinit` into a second file, then `kvno HTTP/host.test.gokrb5@TEST.GOKRB5` and `klist -s`. |

The managed checks load the two caches through their explicit paths, compare the returned principal and ticket metadata, and compare the native keytab bytes with a managed keytab built from the same public fixture password. The two original Go cache tests can run with `TESTPRIVILEGED=1` in a disposable container with its own `/etc/krb5.conf` and `/tmp/krb5cc_0`.

## Editing an MIT-issued keytab in a package consumer

On 2026-11-26, the Release NuGet package built from `0378247` matched gokrb5 v8.4.4 at `47cd2e7744531465a983bf457bac38e6ad8f4684` on all 27 metadata and outcome rows. The run used Linux x64, .NET SDK 10.0.114 with runtime 10.0.14, Go 1.22.2, and MIT krb5 1.16.1 in the pinned `kdc-latest` image. The runner creates a fresh `KEYTAB.TEST` realm and issues version-2 keytabs with random AES-256 CTS HMAC SHA-1 keys at KVNO 1. MIT `kinit -k` and `kvno -k` verified the issued file before either application edited it. [Runner](../verify-live-keytab-edits.sh) · [NuGet consumer](../../packaging/KerberosConsumer.cs) · [Go oracle](live_keytab_edits_oracle.go)

| Stage | Matched result |
| --- | --- |
| Load issued file | File order was `app-user`, `HTTP/host.keytab.test`, `unused`. |
| Add, reorder, and prune | Appended the issued `HTTP/backup.keytab.test` entry, moved it to the front, then removed `unused`. The managed `Entries` view obtained before the edits showed every change to `MutableEntries`. |
| Encode and decode | Order remained backup service, client, target service. Each `QualifiedPrincipalName` ended in `@KEYTAB.TEST`. `PrincipalComponentCount` was 1 for the client and 2 for each HTTP service. Name type, both KVNO fields, enctype, and Unix timestamps matched Go at every stage. |
| Select and authenticate | Lookup selected KVNO 1 and enctype 18 for both requested principals. Both clients logged in as `app-user@KEYTAB.TEST` and both verifiers accepted that identity for `HTTP/host.keytab.test@KEYTAB.TEST`. |
| Remove only the target service entry locally | A fresh client still logged in and obtained a new service ticket at KVNO 1 and enctype 18. Direct lookup and verification of the fresh AP-REQ both failed because the local key was missing. Managed reported `KerberosErrorCode.NoKey` (45). Go reported its lookup error and wrapped `KRB_AP_ERR_NOKEY` (45) during verification. |

Run from the repository root on Linux with Docker, the .NET 10 SDK, Go with toolchain selection, and Python 3. The runner restores the consumer from its temporary NuGet feed, diffs the two public metadata transcripts, and removes the realm and its files on exit. Timestamps reflect each fixture's issuance time, so compare the two transcripts within a run. The transcript contains no key bytes.

```sh
bash tests/Kerberos.Tests/verify-live-keytab-edits.sh
```

## Live Kerberos checks

For the live checks, provision a disposable test realm with a synthetic password principal and service keytab, then set the following environment variables.

| Variable | Value |
| --- | --- |
| `KERBEROS_TEST_KDC` | Local test KDC host and TCP port, or UDP port with `KERBEROS_TEST_UDP=1` |
| `KERBEROS_TEST_REALM` | Test realm |
| `KERBEROS_TEST_USERNAME` | Test principal without realm |
| `KERBEROS_TEST_PASSWORD` | Synthetic password |
| `KERBEROS_TEST_SERVICE` | Service principal without realm |
| `KERBEROS_TEST_SERVICE_KEYTAB` | Local service keytab path |
| `KERBEROS_TEST_CLIENT_LOG_ORACLE` | Optional transcript from `client_logging_oracle.go` against the same disposable MIT KDC |
| `KERBEROS_TEST_EXPECT_PAC` | Set to `1` to require an AD Domain Users group SID in the verified PAC |
| `KERBEROS_TEST_EXPECT_PARTIAL_PAC` | Set to `1` for a fixture that sends a non-AD PAC so the runner verifies default strict rejection |
| `KERBEROS_TEST_SERVICE_METADATA_ORACLE` | Optional path to the pinned Go comparison executable. Pipe one native MIT AP-REQ into the runner when set. |
| `KERBEROS_TEST_SERVICE_METADATA_ADDRESS` | Optional client IP for the native comparison. Requires a ticket with client addresses when set. Defaults to loopback for addressless tickets. |
| `KERBEROS_TEST_UDP` | Set to `1` to prefer UDP requests |
| `KERBEROS_TEST_RENEW` | Set to `1` to check scheduled refresh with a controlled client clock |
| `KERBEROS_TEST_U2U` | Set to `1` to request a user-to-user ticket in an isolated MIT realm |
| `KERBEROS_TEST_KPASSWD` | Optional password change endpoint TCP host and port |
| `KERBEROS_TEST_KPASSWD_USERNAME` | Dedicated disposable principal for changing its own password |
| `KERBEROS_TEST_KPASSWD_PASSWORD` | Original password |
| `KERBEROS_TEST_KPASSWD_REPLACEMENT` | Temporary password to test before restoration |
| `KERBEROS_TEST_CLIENT_KEYTAB` | Optional pre-provisioned client keytab path |
| `KERBEROS_TEST_CCACHE` | Optional pre-provisioned MIT FILE cache path |

The live checks obtain a TGT and service ticket, verify the service exchange and replay rejection, compare the session key with each side's result, and send a loopback HTTP SPNEGO request. The optional cache and keytab paths must correspond to the provided username and realm. Live credentials are environment inputs and are not fixture files.

With the live settings exported for the disposable MIT KDC, run these commands from the repository root. Set `gokrb5_v8` to the pinned Go module directory and `work` to a private temporary directory.

```sh
reference="$PWD/tests/Kerberos.Tests/Reference"
go -C "$gokrb5_v8" run -mod=readonly "$reference/client_logging_oracle.go" > "$work/client.log"
KERBEROS_TEST_CLIENT_LOG_ORACLE="$work/client.log" dotnet run --project tests/Kerberos.Tests -c Release
```

The live comparison checks the login, service-ticket insert, cache hit, and destroy lines in order, including the line feeds and UTC time format. The two exchanges may receive different expiration times, so the managed comparison takes its expected times from the issued tickets. The offline checks also cover successful and rejected renewals and metadata reads from the logger.

For the native metadata comparison, build these helpers and run from the repository root with the live test settings above. Set `gokrb5_v8` to the pinned Go module directory and `work` to a private temporary directory. Use a private MIT FILE cache initialized with `kinit` in the disposable realm. Use `kinit -a` and set `KERBEROS_TEST_SERVICE_METADATA_ADDRESS` to an address in the ticket to exercise address checking.

```sh
reference="$PWD/tests/Kerberos.Tests/Reference"
go -C "$gokrb5_v8" build -mod=readonly -o "$work/service-metadata-oracle" "$reference/service_metadata_oracle.go"
cc $(krb5-config --cflags krb5) -o "$work/service-metadata-mit" "$reference/service_metadata_mit.c" $(krb5-config --libs krb5)
"$work/service-metadata-mit" "$KERBEROS_TEST_SERVICE@$KERBEROS_TEST_REALM" |
  KERBEROS_TEST_SERVICE_METADATA_ORACLE="$work/service-metadata-oracle" dotnet run --project tests/Kerberos.Tests -c Release
```

The runner calls public `KerberosService.Verify` and compares the returned metadata with fields populated by Go `service.VerifyAPREQ` on the same request. It compares PAC identity and group metadata when the PAC verifies. The local `BadMatch` and `TicketNotYetValid` checks call the principal and lifetime validation methods shared by the verifier using decoded test metadata.

The HTTP checks exercise header negotiation and redirects for `HTTP/host.test.gokrb5` and `HTTP/cname.test.gokrb5` when those principals are present in the service keytab for the test realm. The test transport routes their URLs to the loopback listener.

The upstream trust scenario accepts `KERBEROS_TEST_TRUSTED_KDC`, `KERBEROS_TEST_TRUSTED_RESOURCE_KDC`, and the corresponding `KERBEROS_TEST_TRUSTED_CLIENT_KEYTAB` and `KERBEROS_TEST_TRUSTED_SERVICE_KEYTAB` paths. It uses TEST.GOKRB5 and RESDOM.GOKRB5. The upstream short-ticket scenario accepts `KERBEROS_TEST_SHORT_KDC`, `KERBEROS_TEST_SHORT_CLIENT_KEYTAB`, and `KERBEROS_TEST_SHORT_SERVICE_KEYTAB`.

The six-profile interoperability scenario accepts `KERBEROS_TEST_PROFILE_KDC`, `KERBEROS_TEST_PROFILE_REALM`, `KERBEROS_TEST_PROFILE_USERNAME`, `KERBEROS_TEST_PROFILE_PASSWORD`, `KERBEROS_TEST_PROFILE_CLIENT_KEYTAB`, `KERBEROS_TEST_PROFILE_SERVICE_KEYTAB`, and `KERBEROS_TEST_PROFILE_SERVICE`. It verifies caller-configured and generated exchanges and standalone SPNEGO establishment with each profile enabled individually. It also reproduces the pinned Go client's cache behavior when the test KDC rejects renewal of an expired service ticket.

## Configuration key casing

Go 1.22.2 uses Unicode 15.0.0 simple lowercase for keys in `[libdefaults]`, within `[realms]` blocks, and in `[domain_realm]`. The managed parser uses BCL invariant casing for ASCII and the pinned Go mappings for other scalars. The fixture covers `KDC_TİMESYNC`, `ADMİN_SERVER`, `KDC`, and exact and suffix domain mappings. It also covers Latin titlecase, Cherokee, Osage, simple sigma casing, and two capitals whose mappings were added in Unicode 16.0. The later `İSTANBUL.example` entry replaces `istanbul.example` and keeps the original realm value. Realm lookup remains case-sensitive and accepts a trailing dot. Invalid directive diagnostics retain the original spelling. [Case fixture](configuration-key-casing.conf) · [Pinned Go parser](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config/krb5conf.go) · [Managed checks](../ConfigurationInputTests.cs)

The managed runner compares the SHA-256 of the UTF-8 lowercase output for all 1,112,064 Unicode scalars in order with the Go fixture. Regenerate the digest and the non-ASCII range rows from the repository root using Go 1.22.2. [Go oracle](configuration_key_lowercase_oracle.go) · [Digest fixture](configuration-key-lowercase.txt)

```sh
reference=tests/Kerberos.Tests/Reference
GOTOOLCHAIN=go1.22.2 go run "$reference/configuration_key_lowercase_oracle.go" \
  > "$reference/configuration-key-lowercase.txt"
GOTOOLCHAIN=go1.22.2 go run "$reference/configuration_key_lowercase_oracle.go" -ranges
```

The Release runner passed on .NET 10.0.14 with Linux x64 ICU 74.2 and invariant globalization, and Windows x86 NLS and invariant globalization on Windows Server 2022 build 20348.587. The invariant runs used `DOTNET_SYSTEM_GLOBALIZATION_PREDEFINED_CULTURES_ONLY=0` for formatting tests that construct a named culture. A comparison through the two public parsers also matched stored domain keys and realm resolution in all four modes for 1,112,060 scalars placed inside `PROBE-<hex>-<scalar>.Example` keys. Config delimiters (`LF`, `#`, `;`, and `=`) were covered by the scalar digest.

At `06ffe52`, the x64 Kerberos suite and cache consumer also passed on Windows Server 2022 and 2025 with both NLS and invariant globalization. The Linux integration run regenerated all 186 non-ASCII range rows and the scalar digest using Go 1.22.2, matched the source-table hash in the package notice, and passed the seven-package distribution check.

## PAC verification checksum input

Go populates `ZeroSigData` with an independent copy before parsing the header. `Data` aliases the caller's input. Processing updates `ZeroSigData` in place, so a saved alias observes the cleared signatures even after a service checksum failure. The managed `VerifyWithChecksumInput` returns a fresh, read-only snapshot on successful verification of the caller-supplied PAC. Verification requires the logon, client, server signature and KDC signature buffers and checks the service checksum with usage 17. [Pinned Go processing](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/pac/pac_type.go) · [Managed verifier](../../../src/Kerberos/KerberosPac.cs)

The standalone and nested fixtures carry the same signed bytes. The comparison checks the entire 800-byte encoding, including the directory, padding, and both checksum type words. Only the 12-byte AES-256 SHA-1 service signature and 16-byte HMAC-MD5 KDC signature are cleared. Any RODC identifier and bytes after it remain in the checksum input. Go's signature parser chooses sizes for HMAC-MD5 and AES-SHA1. The managed verifier uses its existing checksum profiles to choose sizes. The managed checks also reject altered padding, appended data, a corrupt service signature, missing required buffers and a wrong service key. [Pinned Go signature parser](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/pac/signature_data.go) · [Go oracle](pac_checksum_input_oracle.go) · [Managed replay](../PacReferenceTests.cs) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

```sh
GOWORK=off GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly \
  "$PWD/tests/Kerberos.Tests/Reference/pac_checksum_input_oracle.go" \
  | diff -u tests/Kerberos.Tests/Reference/pac-checksum-input.hex -
dotnet run --project tests/Kerberos.Tests -c Release
python3 tests/packaging/verify.py
```

Go 1.22.2 reproduced the fixture byte for byte. The .NET SDK 10.0.114 Release runner and the fresh-feed Kerberos package consumer both passed on Linux x64.

## PAC credential envelope

The oracle calls pinned `pac.CredentialsInfo.Unmarshal` with a deliberately mismatched key type. The normal, high-bit enctype and empty vectors reach Go's key-type check after all envelope fields are populated. The remaining vectors stop at a truncated header or a nonzero version. Both Go and managed standalone decoding copy the opaque payload. The managed runner also reads the fields from `KerberosPac.CredentialsInfo`, checks public construction with full-width values, and checks that a truncated type-2 buffer raises an error on explicit inspection. [Pinned Go decoder](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/pac/credentials_info.go#L18-L55) · [Go oracle](pac_credentials_info_oracle.go) · [Managed checks](../PacReferenceTests.cs) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

The oracle and managed tests cover payload lengths 4,087, 4,088, 4,089, 4,096 and 8,192. An eight-byte header leaves 4,088 bytes in the pinned reader’s buffer. A larger payload produces a short-read error. Both implementations retain the first 4,088 bytes and leave the remaining bytes zero in the partial result. Managed callers can read that result through `PacCredentialsInfoException.PartialValue`.

```sh
GOWORK=off GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly \
  "$PWD/tests/Kerberos.Tests/Reference/pac_credentials_info_oracle.go" \
  | diff -u tests/Kerberos.Tests/Reference/pac-credentials-info.txt -
dotnet run --project tests/Kerberos.Tests -c Release
python3 tests/packaging/verify.py
```
