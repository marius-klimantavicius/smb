# gokrb5 v8.4.4 public API map

The [symbol map](symbols.tsv) accounts for **1,427 library declarations and members across 34 Go packages** in `github.com/jcmturner/gokrb5/v8`. It includes 19 packages with no upstream test files. The map also records 8 declarations in the tagged example commands and 130 in the two test-support packages. The [package inventory](packages.tsv) includes the module root, which contains package documentation and exports zero symbols.

The Go source is commit `47cd2e7744531465a983bf457bac38e6ad8f4684`. Managed source locations refer to commit `4630003e5e9b9d9cf608d973fe97c67328971753`. The verification command below rebuilds the standalone assembly, resolves named members and checks source positions. Behavioral evidence has its own [219-test inventory](../../tests/Kerberos.Tests/Reference/upstream-tests.md). [Pinned Go module](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8)

| Status | Library rows | How to read the mapping |
| --- | ---: | --- |
| `exact` | 1,001 | A direct public operation, value or model for the named Go declaration. Ordinary .NET spelling, async calls, throwing methods, getters expressed as properties and record construction are included. A type row covers the type itself. Each member has its own assessment. |
| `surface` | 294 | The public design changes how callers express the operation. The row identifies the projection, composition, discriminant, alternative result or signature difference. |
| `internal` | 48 | A private or internal implementation supplies some or all of the operation. The row identifies the relevant implementation and its visibility in the standalone assembly. |
| `missing` | 59 | No corresponding member for the named contract was identified. The evidence column points to the closest managed model or consumer. |
| `omitted` | 25 | The port expressly excludes the operation or data model in its existing scope documentation. These rows cover key-dumping text output and typed PAC credential buffers. [Reference API](../../src/Kerberos/REFERENCE-API.md) · [Coverage](../../src/Kerberos/PORT-COVERAGE.md) |

Each TSV row identifies the upstream package, spelling, declaration kind and source line, followed by the assessment, managed member, declaration evidence and any calling notes. Managed names are relative to `Smb.Kerberos` unless qualified with `System`. BCL evidence uses the declaring assembly and reflected member name. An exact symbol mapping establishes an API counterpart. Identical runtime behavior, including error paths, requires the separate test evidence.

## Ordinary gaps that affect callers

- **Generic GSS mechanism consumers** lack `Mechanism.MIC`, `VerifyMIC`, `Wrap` and `Unwrap` through `IGssMechanism`. The managed interface has four context-establishment members. MIC and integrity Wrap token operations are available directly. Go's `ContextToken.Unmarshal` likewise has concrete managed decoders but no decoder on `IGssContextToken`. These are interface contract gaps, including for third-party implementations. [Go interfaces](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/gssapi/gssapi.go#L50-L55) · [Managed interfaces](../../src/Kerberos/GssContext.cs) · [Token operations](../../src/Kerberos/GssMessageTokens.cs)
- **Standalone message processing** lacks the typed KRB-CRED plaintext and credential-entry model. The AS/TGS exchange result also lacks Go's decrypted reply field. Ticket issuance and a public decrypted ticket model remain unrepresented. Applications can inspect the outer KRB-CRED envelope, verify an AS reply, verify a TGS reply with its already decoded part, and validate authenticated ticket lifetimes. [Messages audit](../../tests/Kerberos.Tests/Reference/messages-api.md) · [Credential envelope](../../src/Kerberos/CredentialMessage.cs) · [Reply model](../../src/Kerberos/KdcMessages.cs)
- **Crypto extensions** cannot supply a caller-defined implementation of Go's 21-member `etype.EType`. The six built-in profiles have their own mappings for all 126 receiver methods. Managed message encryption returns the encrypted envelope. Go's AES and triple-DES message methods also return the next IV. The source rows distinguish those results from the public raw-data encryption tuple. [Go interface](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/etype/etype.go) · [Managed profiles and operations](../../src/Kerberos/KerberosCryptography.cs) · [Existing vector evidence](../../tests/Kerberos.Tests/Reference/crypto-vectors.md)
- **Client cache inspection and edits** differ for callers using Go's writable `Cache.Entries`. Managed clients expose detached metadata, lookup and removal. The returned service ticket carries ticket material, while the metadata record carries the principal and times. There is also no writable `CCache.Path` property. [Cache metadata](../../src/Kerberos/KerberosServiceCacheMetadata.cs) · [Client](../../src/Kerberos/KerberosClient.cs) · [FILE cache model](../../src/Kerberos/CredentialCache.cs)
- **PAC metadata consumers** can read the logon flags value but have no named equivalents for the 12 Go `USERFLAG_*` assignments. Several wire lengths and offsets are consumed during decode and omitted from the managed records. The public contract for these fields differs even when both decoders read the same packet. [Go validation information](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/pac/kerb_validation_info.go) · [Managed PAC records and decoders](../../src/Kerberos/KerberosPac.cs)

The current kadmin map includes the standalone `PasswordChangeRequest.Create` factory, the request encoder's partial outputs through `TryEncode`, and the client's typed exception carrying an authenticated rejection. [kadmin audit](../../tests/Kerberos.Tests/Reference/kadmin-api.md)

## Counting declarations and selectors

The library total comprises 107 types, 140 package functions, 355 receiver methods, 35 declared interface methods, 401 named fields, five embedded fields, 383 constants and one variable. The 35 interface methods comprise 21 on `etype.EType`, eight on `gssapi.Mechanism`, four on `gssapi.ContextToken` and two on `service.SessionMgr`. Separate Go names with the same numeric value or managed target have separate rows.

The AST follows exported field and signature types. This includes 11 externally reachable fields and methods on `keytab.entry` and `keytab.principal`, and two on `credentials.principal`. These are accessible through values such as `Keytab.Entries` and `CCache.DefaultPrincipal`. Private implementation types reachable only through private state have no declaration rows. The `CCache.Header` field is counted even though its Go struct has no public child fields.

Additional selectors reuse declarations already counted, or come from a dependency. Their calling paths are as follows.

| Go selectors | Managed use |
| --- | --- |
| `ASReq` and `TGSReq` promote five fields each from `KDCReqFields`. `ASRep` and `TGSRep` promote eight each from `KDCRepFields`. | Apply the corresponding field row to the flattened `KdcRequest` or `KdcReply`. This includes the missing `DecryptedEncPart` on both reply types. [Messages audit](../../tests/Kerberos.Tests/Reference/messages-api.md) |
| `types.PAEncTimestamp.{EType,KVNO,Cipher}` | `EncryptedData.{Type,KeyVersion,Cipher}`. The Go declaration defines a type with the fields of `EncryptedData`. Its independently declared `Unmarshal` has a row. [Types audit](../../tests/Kerberos.Tests/Reference/types-api.md) |
| `spnego.NegTokenTarg.{NegState,SupportedMech,ResponseToken,MechListMIC}` | `SpnegoResponseToken.{State,SupportedMechanism,ResponseToken,MechanismListMic}`. Go defines a distinct type using the underlying response fields. [Negotiation records](../../src/Kerberos/Spnego.cs) |
| `gssapi.ContextFlags.{Bytes,BitLength}` | `GssLegacyContextFlags.{Bytes,BitLength}` retains both mutable fields of the upstream ASN.1 bit string. [Legacy flags](../../src/Kerberos/GssContext.cs) |
| `spnego.Client` embeds `*net/http.Client` | Supply and retain a `System.Net.Http.HttpClient` with its chosen `Timeout` and handler. The handler controls transport and cookies (`HttpClientHandler.CookieContainer`). The wrapper declares the mapped Do/Get/Head/Post/PostForm methods. There is no matching per-redirect `CheckRedirect` callback or public idle-only `CloseIdleConnections` on the wrapper. [HTTP wrapper](../../src/Kerberos/KerberosHttp.cs) |

The IANA check covers 299 constants and three other exports across 13 packages. The verifier regenerates the pinned registry fixture and runs the existing C# checks for names, aliases, numeric widths, values and lookups. The `messages`, `types`, `config` and `kadmin` counts reconcile to 204, 113, 61 and 22. [Registry oracle](../../tests/Kerberos.Tests/Reference/iana_registry_oracle.go) · [Managed registry checks](../../tests/Kerberos.Tests/KerberosIanaTests.cs) · [Configuration audit](../../tests/Kerberos.Tests/Reference/config-api.md)

## Examples and test support

The five files selected by the `examples` build tag are separate commands. Both `example-AD.go` and `httpServer.go` export the same four session-store names, so the map qualifies them by filename. `example.go` maps to the client and server modes, `example-AD.go` to the client and server with `--show-ad`, `httpClient.go` to client mode, `httpServer.go` to server mode, and `longRunningClient.go` to renew mode. [Managed example entry points](../../examples/Kerberos.Http/Program.cs)

The `test` and `test/testdata` packages are importable Go test support. Their 130 exports are included as `test-only`. The map identifies all six environment gate symbols and all 124 test-data names. For 59 fixture constants it links identical octets in a checked-in hex file or a specific row of a reference file. The remaining fixture rows identify upstream inputs without claiming a byte-for-byte match. [Reference fixture provenance](../../tests/Kerberos.Tests/Reference/README.md)

## Reproduce the audit

Run from this repository with a local Git clone containing the pinned Go commit, Python 3.12, Go and the .NET 10 SDK. The recorded run used Go 1.22.2 and SDK 10.0.114.

```sh
python3 docs/kerberos-api/tools/verify.py /path/to/gokrb5
```

The verifier extracts the immutable `v8/` Git tree to a temporary directory. It compares Linux and Windows amd64 selections from `go list` with cgo disabled. It checks every selected file against the AST scan and includes `test/testdata` explicitly because `./...` skips that directory. It checks the tagged examples as separate source files. The Go symbol list must match the first four TSV columns in order.

The .NET catalog uses SDK Roslyn source locations and reflection against the built standalone assembly. It includes positional record properties, nested registry types, interface methods, constructors and nonpublic implementation members. It checks public accessibility of the enclosing type. For a BCL target it checks the runtime metadata. For a missing or omitted symbol the evidence column identifies the reviewed source boundary. Those judgments and the mapping notes are maintained by source review.

To update the map after a managed change, edit the affected rows in `symbols.tsv` and run the verifier with `--refresh-packages` to regenerate only the package totals. Rerun the command above to verify both checked-in files. The audit performs no network authentication, ticket exchange or new protocol probes.
