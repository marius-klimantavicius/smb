# gokrb5 v8.4.4 config audit

The inventory covers all three production files at `47cd2e7744531465a983bf457bac38e6ad8f4684`. The Go AST lists 61 declarations and members across six types, 42 fields, six package functions, six receiver methods and one constant. Behavior was compared with the managed configuration at `d976f3a` using Go 1.22.2 and .NET SDK 10.0.114. [Pinned source](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config)

## Public surface

An arrow maps a Go symbol to its managed counterpart. Unqualified managed members belong to the type in the same row.

| Go type | Managed type and fields | Receiver methods |
| --- | --- | --- |
| `Config` | `KerberosConfiguration`. `LibDefaults → Defaults`, `Realms → Realms`, `DomainRealm → DomainRealms`. | `JSON → ToJson`, `ResolveRealm → ResolveRealm`, `GetKDCs → GetKdcEndpointsAsync`, `GetKpasswdServers → GetPasswordEndpointsAsync`. |
| `LibDefaults` | `KerberosLibraryDefaults`. See the field mapping below. | None |
| `Realm` | `KerberosRealmConfiguration`. `Realm → Name`, `AdminServer → AdminServers`, `DefaultDomain → DefaultDomain`, `KDC → Kdcs`, `KPasswdServer → PasswordServers`, `MasterKDC → MasterKdcs`. | None |
| `DomainRealm` | `KerberosConfiguration.DomainRealms`, a read-only dictionary interface. Go exposes a named writable map. | None |
| `Invalid` | `KerberosConfigurationException` with `Kind = Invalid`. | `Error → Message`. |
| `UnsupportedDirective` | `KerberosConfigurationException` with `Kind = UnsupportedDirective`, exposed through `out warning`. | `Error → Message`. |

| `LibDefaults` fields | Managed members |
| --- | --- |
| `AllowWeakCrypto`, `Canonicalize`, `DefaultClientKeytabName`, `DefaultKeytabName`, `DefaultRealm`, `ExtraAddresses`, `Forwardable`, `IgnoreAcceptorHostname`, `K5LoginAuthoritative`, `K5LoginDirectory`, `NoAddresses`, `Proxiable`, `RealmTryDomains`, `RenewLifetime`, `SafeChecksumType`, `TicketLifetime` | Same names. For duration fields, the `TimeSpan` properties project whole ticks. Public `Get…Nanoseconds()` and `With…Nanoseconds(long)` methods provide exact reads and edits for `Clockskew`, `RenewLifetime`, and `TicketLifetime`. |
| `CCacheType`, `Clockskew`, `DNSCanonicalizeHostname`, `DNSLookupKDC`, `DNSLookupRealm`, `KDCDefaultOptions`, `KDCTimeSync`, `PreferredPreauthTypes`, `RDNS`, `UDPPreferenceLimit`, `VerifyAPReqNofail` | `CredentialCacheType`, `ClockSkew`, `DnsCanonicalizeHostname`, `DnsLookupKdc`, `DnsLookupRealm`, `KdcDefaultOptions` (`KerberosFlags`), `KdcTimeSync`, `PreferredPreauthenticationTypes`, `ReverseDns`, `UdpPreferenceLimit`, `VerifyApplicationRequestNoFail`, respectively. |
| `DefaultTGSEnctypes`, `DefaultTktEnctypes`, `PermittedEnctypes` | `DefaultServiceTicketEncryptionTypes`, `DefaultInitialTicketEncryptionTypes`, `PermittedEncryptionTypes`, respectively. |
| `DefaultTGSEnctypeIDs`, `DefaultTktEnctypeIDs`, `PermittedEnctypeIDs` | `GetServiceTicketTypes()`, `GetInitialTicketTypes()`, `GetPermittedTypes()` compute IDs from the name lists. JSON also derives the IDs and applies Go's weak-name filtering. Go stores all three ID slices as independently writable fields. |

| Go package symbol | Managed entry point |
| --- | --- |
| `New` | `new KerberosConfiguration()` |
| `Load`, `NewFromString`, `NewFromReader` | `Load(path)`, `Parse(string)`, `Parse(TextReader)`, each with an overload exposing `out warning`. |
| `NewFromScanner` | `Parse(TextReader)` is the closest entry point. Go also accepts a caller-configured scanner with its own split function and token limit. |
| `InvalidErrorf` | Construct `KerberosConfigurationException(Invalid, message)`. Go formats and prefixes the message in its factory. |
| `WeakETypeList` | `KerberosLibraryDefaults.WeakEncryptionTypes` |

The standalone API map lists the entry points and the warning overloads. Its description of the properties as Go getters and setters leaves out the init-only fields, parsed read-only collections and independently editable Go ID slices. The map groups the reader and scanner entry points without describing scanner control or read-error behavior. The standalone README uses `Load(path)`, which discards the warning. The coverage notes cite loopback SRV fallback, which the empty-answer comparison below qualifies. [API mapping](../../../src/Kerberos/REFERENCE-API.md) [Standalone README](../../../src/Kerberos/README.md) [Coverage notes](../../../src/Kerberos/PORT-COVERAGE.md)

## Verified differences

For text cases, replay the same input with Go `NewFromString`, `NewFromReader`, `NewFromScanner` with the default splitter, and `Load`. Use managed `Parse(string, out var warning)`, `Parse(new StringReader(text), out var warning)` and `Load(path, out var warning)`. Write file cases as UTF-8, including a BOM only where specified.

| Priority and reproduction | Pinned Go | Managed |
| --- | --- | --- |
| **1. Password DNS fallback (resolved).** Enable DNS and use realm `SMB.TEST.` with `tcp = false`. Vary the `_kpasswd._udp.SMB.TEST.` reply and offer an SRV answer for `_kerberos-adm._udp.SMB.TEST.`. | With Go 1.22.2 on Linux, NOERROR with zero answers and recursion available, and NXDOMAIN, both return `*net.DNSError` with `IsNotFound`, count 0, and an empty map. SERVFAIL and resolver dial errors also return `*net.DNSError`. An ordinary SRV answer returns its target and port. `_kerberos-adm` is queried only if `_kpasswd` succeeds with zero records, which none of these responses produce. | NOERROR with zero answers and NXDOMAIN now raise `KerberosException` with distinct DNS failure reasons. SERVFAIL raises `KerberosException` with the resolver error as its cause. An ordinary SRV answer returns its target and port. All four cases query only `_kpasswd`. Both implementations still prefer a configured KDC to DNS. |
| **1. UTF-8 BOM.** Prepend U+FEFF to [configuration-sections.conf](configuration-sections.conf), whose first header is `[libdefaults]`. | Every entry point returns one realm with `DefaultRealm = ""` and a nil error. | Fixed. String, reader, and file load all return one realm with `DefaultRealm = ""` and a null warning. At `d976f3a`, file load consumed the BOM and returned `CURRENT.TEST`. |
| **2. Programmatic edits.** Load the sections fixture. Overwrite `host.example.test` in the map with `EDITED.TEST`, rename the first realm, set the default realm to that name and set the first KDC to `edited.test:1088`. | The same config instance resolves `host.example.test.` to `EDITED.TEST` and returns the edited default KDC. | Mutation through an `IDictionary` cast of the parsed map throws `NotSupportedException`. A replacement map and record `with` expressions return the edited results on a new config. |
| **2. Independent encryption IDs.** Start with defaults. Set initial ticket names to `["aes128-cts"]`. Also set Go's service IDs to `[]int32{17,18}` and permitted IDs to `[]int32{}`. Inspect the three JSON ID lists. | Initial IDs stay `[18,17,23]`. Service IDs are `[17,18]` and permitted IDs are `[]`. | Initial IDs become `[17]` in the getter and JSON. Service and permitted IDs stay `[18,17,23]`. There is no public assignment for the ID lists. |
| **2. Reader failure and line length.** Append a reader failure after the complete sections fixture. Separately prepend a comment line consisting of `#` plus 65,536 `x` characters. | Both scanner errors are omitted from the configuration result. The failing reader yields the parsed fixture and nil error. The long comment yields defaults and nil error for all entry points. A scanner with `Buffer(nil, 128*1024)` reads the long comment and returns `CURRENT.TEST`. | A `TextReader.ReadLine()` that throws `IOException` after the fixture propagates that exception. All three entry points read past the long comment and return `CURRENT.TEST`. |
| **2. Warning and fatal result.** Load [configuration-populated.conf](configuration-populated.conf). Then replace its entire `v4_instance_convert` block with `V4_REALM = LEGACY.TEST`. Separately try `[libdefaults]\npreferred_preauth_types = 17, 16\n` and a load from a nonexistent file in an existing directory. | The original returns three usable realms and `UnsupportedDirective`. The uppercase case returns three usable realms and nil error. The spaced list and missing file each return a nil config and `*errors.errorString`. | The original and uppercase case return three usable realms with `Kind = UnsupportedDirective` in the warning overloads. The spaced list throws `KerberosConfigurationException` with `Kind = Invalid` and the missing file throws `FileNotFoundException`. |
| **3. Configured endpoint spelling.** Look up the password server for `SINGLE.TEST` in [configuration-endpoint-order.conf](configuration-endpoint-order.conf). Also disable DNS on the populated fixture and look up password servers for `EXAMPLE.TEST`. | The first call returns count 1 and map entry `1: "single-password.test"`. The parsed admin-derived IPv6 entry in the second result is `[2001:464`. | The typed endpoint formats as `single-password.test:464`. The second result includes the usable `[2001:db8::10]:464` endpoint, and JSON preserves Go's parsed spelling. |
| **3. Endpoint list aliases.** Supply a two-entry KDC array or slice `["one.test:88", "two.test:88"]`, retain it and the list read from the realm, then look up KDCs. | With Go 1.22.2 and `rand.Seed(2)`, both aliases read `["two.test:88", "one.test:88"]` after lookup. | Both aliases keep their original order across 64 calls. Fresh reads and JSON publish the selected realm's reverse preference order. |
| **3. CR-only input.** Replace each LF in the sections fixture with CR. | Returns defaults with zero realms. | Fixed. All three entry points return defaults with zero realms. At `d976f3a`, all three split on bare CR and returned `CURRENT.TEST` and one realm. |
| **3. Public duration precision (resolved).** Read `clockskew` from the populated fixture or assign any [signed duration vector](configuration-durations.txt). | `Clockskew` exposes 101 ns from the populated fixture. All three public fields and their JSON values expose the signed nanosecond count. | `ClockSkew` exposes one 100 ns tick and `GetClockSkewNanoseconds()` returns 101 ns. The exact read and copy methods and JSON match Go for all three fields across the signed vectors. |

For the DNS row, redirect Go's `net.DefaultResolver` using `net.Resolver{PreferGo: true, Dial: ...}` to a loopback mock. Test a resolver dial error by returning an error from `Dial`. Set recursion available on the empty NOERROR reply to exercise the no-records case. An empty reply with neither recursion available nor authoritative set is a lame referral in Go and can retry `_kpasswd`. The terminal dot on the Go input keeps the query absolute. The managed fixture uses a loopback `DnsResolvers` endpoint and supplies the same DNS response codes. For the reader row, use Go `io.MultiReader(strings.NewReader(text), failingReader)` with `io.ErrUnexpectedEOF` after the prefix, and the equivalent throwing `TextReader`. [Managed DNS fixture](../DnsDiscoveryTests.cs)

The unmodified default, populated and repeated-section JSON fixtures reproduced byte for byte in Go and passed the managed JSON checks. LF and CRLF produce the same result on the sections fixture. Both APIs resolve `host.example.test.` to `HOST.TEST`, `sub.example.test` to `CURRENT.TEST`, and both `HOST.EXAMPLE.TEST.` and `unmapped.test` to the empty string. The endpoint-order checks passed on both sides for duplicate realms, configured and admin-derived endpoints, and single endpoints. [Configuration JSON checks](../ConfigurationJsonTests.cs) [Managed endpoint order checks](../ConfigurationEndpointOrderTests.cs) [Intentional endpoint behavior](../../../docs/upstream-baseline.md#configured-endpoint-order-after-lookup)

## Input decoding and line boundaries

Go's default scanner splits on LF, removes one trailing CR from each token, and keeps the UTF-8 BOM as input. `Load` now restores a UTF-8 BOM consumed by `StreamReader`. The managed parser applies the same line boundaries to strings and character streams. Readers that supply only `ReadLine()` can still pass pre-split lines. `Load` continues to decode BOM-marked UTF-16 and UTF-32 files in either byte order. `Parse(TextReader)` uses the characters supplied by the caller's reader, so a reader that consumes a BOM during decoding determines whether that character reaches the parser. [Go scanner](https://github.com/golang/go/blob/go1.22.2/src/bufio/scan.go) [.NET StreamReader](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Private.CoreLib/src/System/IO/StreamReader.cs) [Managed input tests](../ConfigurationInputTests.cs)

The four pinned Go entry points and the three managed entry points were compared on the sections fixture with LF, CRLF, and CR-only input, each with and without a leading UTF-8 BOM. Two mixed cases included LF, CRLF, an embedded CR in a Unicode value, a trailing CR at EOF, and repeated `[realms]` headers. A comment containing CR kept the adjacent headers at the same logical line position. Adding a blank line moved the next header and cleared the realms. All eight cases returned matching JSON and no warnings. The managed tests also exercise one-character reads and BOM-marked UTF-16 and UTF-32 files. [Managed input tests](../ConfigurationInputTests.cs)

## Replay the baseline

Run from the repository root with a pinned Go checkout at `gokrb5`. The existing AST inventory can target `config` by substituting the package directory. The fixture README has the Go JSON commands and the managed suite command. [Fixture instructions](README.md)

```sh
reference="$PWD/tests/Kerberos.Tests/Reference"
gokrb5=/path/to/gokrb5
probe_dir=$(mktemp -d)
sed 's@v8/messages@v8/config@g' "$reference/messages_api_inventory.go" > "$probe_dir/inventory.go"
go run "$probe_dir/inventory.go" "$gokrb5"
go -C "$gokrb5/v8" run -mod=readonly "$reference/configuration_endpoint_order_oracle.go" \
  "$reference/configuration-endpoint-order.conf"
```
