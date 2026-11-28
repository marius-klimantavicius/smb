# gokrb5 v8.4.4 config audit

The inventory covers all three production files at `47cd2e7744531465a983bf457bac38e6ad8f4684`. The Go AST lists 61 declarations and members across six types, 42 fields, six package functions, six receiver methods and one constant. Behavior was compared with the managed configuration at `d976f3a` using Go 1.22.2 and .NET SDK 10.0.114. [Pinned source](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config)

## Public surface

An arrow maps a Go symbol to its managed counterpart. Unqualified managed members belong to the type in the same row.

| Go type | Managed type and fields | Receiver methods |
| --- | --- | --- |
| `Config` | `KerberosConfiguration`. `LibDefaults → Defaults`, `Realms → Realms`, `DomainRealm → DomainRealms`. | `JSON → ToJson`, `ResolveRealm → ResolveRealm`, `GetKDCs → GetKdcHostsAsync`, `GetKpasswdServers → GetPasswordHostsAsync`. `SetDefaults`, `SetRealms`, and `SetDomainRealms` replace each value on the same config. `SetDefaultRealm`, `ReplaceRealm`, and `SetDomainRealm` edit individual values. |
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
| `DefaultTGSEnctypeIDs`, `DefaultTktEnctypeIDs`, `PermittedEnctypeIDs` | `DefaultServiceTicketEncryptionTypeIds`, `DefaultInitialTicketEncryptionTypeIds`, `PermittedEncryptionTypeIds`. The corresponding `GetServiceTicketTypes()`, `GetInitialTicketTypes()`, and `GetPermittedTypes()` return empty lists for null IDs. |

| Go package symbol | Managed entry point |
| --- | --- |
| `New` | `new KerberosConfiguration()` |
| `Load`, `NewFromString`, `NewFromReader` | `Load(path)`, `Parse(string)`, `Parse(TextReader)`, each with an overload exposing `out warning`. |
| `NewFromScanner` | `ParseTokens(IEnumerable<string>)`, with an overload exposing `out warning`. The caller's sequence controls splitting and token size. |
| `InvalidErrorf` | `KerberosConfigurationException.CreateInvalid(format, params object?[] arguments)`. Uses invariant .NET composite formatting and prefixes the message with `invalid krb5 config `. A call without arguments treats the format as literal text. |
| `WeakETypeList` | `KerberosLibraryDefaults.WeakEncryptionTypes` |

The standalone API map lists the entry points and the warning overloads. The managed configuration uses init-only properties and read-only interfaces for parsed collections. The standalone README uses `Load(path)`, which discards the warning. The coverage notes cite loopback SRV fallback, which the empty-answer comparison below qualifies. [API mapping](../../../src/Kerberos/REFERENCE-API.md) [Standalone README](../../../src/Kerberos/README.md) [Coverage notes](../../../src/Kerberos/PORT-COVERAGE.md)

## Pinned test replay

All 11 Go tests and six named realm subtests passed. The managed Release runner passed the corresponding field assertions. The configuration fixtures retain the pinned input, byte for byte, including comments, section ordering, tabs and whitespace-only lines. The JSON test uses the upstream expected JSON, including the programmatic `K5LoginDirectory` edit. [Go configuration cases](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config/krb5conf_test.go) [Go endpoint cases](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config/hosts_test.go) [Managed replay](../UpstreamConfigurationTests.cs)

The five load rows compare the default realm, both DNS flags, lifetime, forwardability, both keytab names, the initial enctype list, realm count, first realm name, admin and password servers, domain and ordered KDC list, second realm KDC and admin lists, and both `test.gokrb5` mapping keys. The ordered list includes the repeated KDC and the hostname that receives port 88.

| Go case | Managed check |
| --- | --- |
| `TestConfig_GetKDCsUsesConfiguredKDC` | DNS-enabled fixture returns exactly `kdc2b.test.gokrb5:88` for a UDP KDC lookup. |
| `TestResolveKDC` | The TCP KDC lookup returns five distinct SRV targets at port 88. Go used the system resolver in an isolated Linux namespace. The managed runner uses its own loopback resolver endpoint, and a separate managed check also passed against the isolated system resolver. [Managed DNS replay](../DnsDiscoveryTests.cs) |
| `TestResolveKDCNoDNS` | TCP lookup with DNS disabled returns both configured loopback KDCs, irrespective of preference order. |
| `TestLoad` | File load yields all listed fields, three realms and no warning. |
| `TestLoadWithV4Lines` | File load yields all listed fields and two usable realms with an `UnsupportedDirective` warning. |
| `TestLoad2` | String parser yields all listed fields, two realms and `NoAddresses = true`. |
| `TestLoadNoBlankLines` | String parser retains all listed fields and both realms across adjacent sections. |
| `TestLoadTabs` | File load retains all listed fields and both realms with the pinned tab indentation. |
| `TestParseDuration` | All seven numeric, clock-form and day-plus-unit strings return the expected durations. |
| `TestResolveRealm` | All six inputs below resolve through the public configuration API. |
| `TestJSON` | `ToJson()` matches the complete expected JSON after setting `K5LoginDirectory` to `/home/test` on a record copy. |
| `TestResolveRealm/unknown.com` | Empty string. |
| `TestResolveRealm/hostname1.example.com` | `EXAMPLE.COM`. |
| `TestResolveRealm/hostname2.example.com` | `TEST.GOKRB5`. |
| `TestResolveRealm/one.two.three.example.com` | `EXAMPLE.COM`. |
| `TestResolveRealm/.test.gokrb5` | `TEST.GOKRB5`. |
| `TestResolveRealm/foo.testlowercase.org` | `lowercase.org`. |

Only `TestResolveKDC` needs a resolver serving the fixture records and `TESTPRIVILEGED=1` in the original Go suite. A disposable loopback resolver supplies those records without a KDC. The full Go offline run passed 186 cases and skipped 39 gated cases. The isolated `config` and `types` run passed all 44 cases with the DNS gate enabled. Both Go runs used 1.22.2 and the managed suite used .NET SDK 10.0.114.

With Linux user namespaces, `ip`, `dnsmasq` and `dig` available, run the original Go DNS test in a private network and mount namespace.

```sh
gokrb5=/path/to/gokrb5
stage=$(mktemp -d)
git -C "$gokrb5" archive 47cd2e7744531465a983bf457bac38e6ad8f4684 v8 | tar -x -C "$stage"
printf 'nameserver 127.0.0.1\n' > "$stage/resolv.conf"
unshare -Urnm bash -euc '
  ip link set lo up
  mount --bind "$1/resolv.conf" /etc/resolv.conf
  dnsmasq --no-daemon --no-resolv --no-hosts --bind-interfaces --listen-address=127.0.0.1 --pid-file= \
    --srv-host=_kerberos._tcp.test.gokrb5,kdc.test.gokrb5,88,0,1 \
    --srv-host=_kerberos._tcp.test.gokrb5,kdc1a.test.gokrb5,88,1,1 \
    --srv-host=_kerberos._tcp.test.gokrb5,kdc2a.test.gokrb5,88,1,1 \
    --srv-host=_kerberos._tcp.test.gokrb5,kdc1b.test.gokrb5,88,2,1 \
    --srv-host=_kerberos._tcp.test.gokrb5,kdc2b.test.gokrb5,88,2,1 &
  resolver=$!
  trap '\''kill "$resolver" 2>/dev/null || true'\'' EXIT
  dig @127.0.0.1 +time=1 +tries=3 +short _kerberos._tcp.test.gokrb5 SRV | rg -q kdc
  GODEBUG=netdns=go INTEGRATION=0 TESTAD=0 TESTPRIVILEGED=1 \
    go -C "$1/v8" test -mod=readonly -count=1 ./config ./types
' bash "$stage"
```

## Verified differences

For text cases, replay the same input with Go `NewFromString`, `NewFromReader`, `NewFromScanner` with the default splitter, and `Load`. Use managed `Parse(string, out var warning)`, `Parse(new StringReader(text), out var warning)` and `Load(path, out var warning)`. Write file cases as UTF-8, including a BOM only where specified.

| Priority and reproduction | Pinned Go | Managed |
| --- | --- | --- |
| **1. Password DNS fallback (resolved).** Enable DNS and use realm `SMB.TEST.` with `tcp = false`. Vary the `_kpasswd._udp.SMB.TEST.` reply and offer an SRV answer for `_kerberos-adm._udp.SMB.TEST.`. | With Go 1.22.2 on Linux, NOERROR with zero answers and recursion available, and NXDOMAIN, both return `*net.DNSError` with `IsNotFound`, count 0, and an empty map. SERVFAIL and resolver dial errors also return `*net.DNSError`. An ordinary SRV answer returns its target and port. `_kerberos-adm` is queried only if `_kpasswd` succeeds with zero records, which none of these responses produce. | NOERROR with zero answers and NXDOMAIN now raise `KerberosException` with distinct DNS failure reasons. SERVFAIL raises `KerberosException` with the resolver error as its cause. An ordinary SRV answer returns its target and port. All four cases query only `_kpasswd`. Both implementations still prefer a configured KDC to DNS. |
| **1. UTF-8 BOM.** Prepend U+FEFF to [configuration-sections.conf](configuration-sections.conf), whose first header is `[libdefaults]`. | Every entry point returns one realm with `DefaultRealm = ""` and a nil error. | Fixed. String, reader, and file load all return one realm with `DefaultRealm = ""` and a null warning. At `d976f3a`, file load consumed the BOM and returned `CURRENT.TEST`. |
| **2. Programmatic edits (resolved).** Load the sections fixture. Overwrite `host.example.test` in the map with `EDITED.TEST`, rename the first realm, set the default realm to that name and set the first KDC to `edited.test:1088`. | The same config instance and a client created before the edit report the edited configuration and KDC. | `SetDomainRealm`, `ReplaceRealm`, and `SetDefaultRealm` produce matching results on the same configuration. Retained .NET collections and record copies have the snapshot semantics below. |
| **2. Independent encryption IDs (resolved).** Start with defaults. Set initial ticket names to `["aes128-cts"]`, service IDs to `[17,18]` and permitted IDs to `[]`. | Initial IDs stay `[18,17,23]`. Service IDs are `[17,18]` and permitted IDs are `[]`. | Assign the original initial IDs along with the new initial names in a `with` expression. The ID properties, JSON, and standalone request bodies match Go. Omitting the initial ID assignment keeps the existing .NET name-based resolution. |
| **2. Reader failure and line length (resolved).** Append a reader failure after the sections fixture. Separately prepend a comment line consisting of `#` plus 65,536 `x` characters. | The failing reader yields the parsed fixture and nil error. The long comment yields defaults and nil error for the default scan. A scanner with `Buffer(nil, 128*1024)` reads the long comment and returns `CURRENT.TEST`. | The `IOException` and oversized line end the default scan with the same results. `ParseTokens` accepts the long comment when the caller's scanner supplies it. |
| **2. Warning and fatal result (resolved).** Load [configuration-populated.conf](configuration-populated.conf), then replace its entire `v4_instance_convert` block with `V4_REALM = LEGACY.TEST`. Separately try `[libdefaults]\npreferred_preauth_types = 17, 16\n` and loading a nonexistent file. | The original returns three usable realms and `UnsupportedDirective`. The uppercase case returns three usable realms and nil error. The spaced list and missing file each return a nil config and `*errors.errorString`. | The original and uppercase case return three usable realms with the same warning behavior. The spaced list throws `KerberosConfigurationException` with `Kind = Invalid` and the missing file throws `FileNotFoundException`. |
| **3. Configured endpoint spelling (resolved).** Look up the password server for `SINGLE.TEST` in [configuration-endpoint-order.conf](configuration-endpoint-order.conf). Also disable DNS on the populated fixture and look up password servers for `EXAMPLE.TEST`. | The first call returns count 1 and map entry `1: "single-password.test"`. The parsed admin-derived IPv6 entry in the second result is `[2001:464`. | `GetPasswordHostsAsync` returns both Go spellings in the corresponding lookups. The typed method formats `single-password.test:464` and returns the usable `[2001:db8::10]:464` endpoint. |
| **3. Endpoint list aliases.** Supply a two-entry KDC array or slice `["one.test:88", "two.test:88"]`, retain it and the list read from the realm, then look up KDCs. | With Go 1.22.2 and `rand.Seed(2)`, both aliases read `["two.test:88", "one.test:88"]` after lookup. | Both aliases keep their original order across 64 calls. Fresh reads and JSON publish the selected realm's reverse preference order. |
| **3. CR-only input.** Replace each LF in the sections fixture with CR. | Returns defaults with zero realms. | Fixed. All three entry points return defaults with zero realms. At `d976f3a`, all three split on bare CR and returned `CURRENT.TEST` and one realm. |
| **3. Public duration precision (resolved).** Read `clockskew` from the populated fixture or assign any [signed duration vector](configuration-durations.txt). | `Clockskew` exposes 101 ns from the populated fixture. All three public fields and their JSON values expose the signed nanosecond count. | `ClockSkew` exposes one 100 ns tick and `GetClockSkewNanoseconds()` returns 101 ns. The exact read and copy methods and JSON match Go for all three fields across the signed vectors. |

For the DNS row, redirect Go's `net.DefaultResolver` using `net.Resolver{PreferGo: true, Dial: ...}` to a loopback mock. Test a resolver dial error by returning an error from `Dial`. Set recursion available on the empty NOERROR reply to exercise the no-records case. An empty reply with neither recursion available nor authoritative set is a lame referral in Go and can retry `_kpasswd`. The terminal dot on the Go input keeps the query absolute. The managed fixture uses a loopback `DnsResolvers` endpoint and supplies the same DNS response codes. For the reader row, use Go `io.MultiReader(strings.NewReader(text), failingReader)` with `io.ErrUnexpectedEOF` after the prefix, and the equivalent throwing `TextReader`. [Managed DNS fixture](../DnsDiscoveryTests.cs)

The unmodified default, populated and repeated-section JSON fixtures reproduced byte for byte in Go and passed the managed JSON checks. LF and CRLF produce the same result on the sections fixture. Both APIs resolve `host.example.test.` to `HOST.TEST`, `sub.example.test` to `CURRENT.TEST`, and both `HOST.EXAMPLE.TEST.` and `unmapped.test` to the empty string. The endpoint-order checks passed on both sides for duplicate realms, configured and admin-derived endpoints, and single endpoints. [Configuration JSON checks](../ConfigurationJsonTests.cs) [Managed endpoint order checks](../ConfigurationEndpointOrderTests.cs) [Intentional endpoint behavior](../../../docs/upstream-baseline.md#configured-endpoint-order-after-lookup)

### Configured host strings

The public string lookups preserve service-name ports, zero-padded ports, casing, whitespace, and portless direct assignments. An empty KDC realm uses the default realm and the last matching entry supplies its KDC list. Password lookups use the realm as supplied. With DNS disabled, the first matching realm supplies its password list. If that list is empty, direct admin assignments use Go's `net.SplitHostPort` syntax and append `:464` to the split host. For example, `[2001:db8::1%eth0]:kadmin` yields `2001:db8::1%eth0:464`. During parsing, Go derives the password server by splitting at the first colon. The string method and configuration JSON expose that spelling, and the typed method supplies a usable IPv6 endpoint.

The loopback tests compare mixed-case DNS targets, invariant decimal ports, and ascending priority. The root SRV target at port zero yields `:0`. Normal NODATA and NXDOMAIN replies produce resolver errors in Go and `KerberosException` in .NET. Both stop password discovery when `_kpasswd` returns either error. Missing configuration raises `KerberosException` with the Go error message. [Pinned Go replay](configuration_raw_hosts_oracle.go) · [Managed DNS tests](../DnsDiscoveryTests.cs) · [Public consumer](../../Kerberos.ConfigurationConsumer.Tests/ConfigurationConsumerTests.cs)

Run the Go replay from the pinned module's `v8` directory and the consumer from the managed repository root.

```sh
go run -mod=readonly /path/to/smb/tests/Kerberos.Tests/Reference/configuration_raw_hosts_oracle.go
dotnet run --project tests/Kerberos.ConfigurationConsumer.Tests -c Release
```

### Fractional ticket lifetimes in AS requests

Resolved. At managed revision `aa465a8`, lifetimes of −1 ns and −99 ns encoded an AS `Till` of 946684800 when the clock read 2000-01-01 00:00:00 UTC. Pinned gokrb5 encoded 946684799. The request factories now round exact lifetimes down to a 100 ns tick before applying them to the clock, so the DER encoder emits the same whole second as Go. The public configuration `TimeSpan` getters still truncate toward zero, and direct `TimeSpan` assignments retain their full tick range.

Go 1.26.0 `testing/synctest` and a managed `TimeProvider` start at the same UTC midnight. The Go probe calls `NewASReqForTGT` and the request body factory used by `NewTGSReq` before preauthentication is attached. The managed test calls `CreateAsRequestForTgt` and `CreateTgsRequestTemplate`. Each side supplies the same duration as the ticket and renewal lifetimes, encodes each request, and decodes its time fields. These representative results match on both sides. [Go probe](configuration_request_lifetimes_oracle_test.go) [Recorded results](configuration-request-lifetimes.txt) [Managed tests](../RequestLifetimeTests.cs)

| Clock offset (ns) | Lifetime (ns) | AS and TGS `Till` (Unix seconds) | AS `RTime` (Unix seconds) | TGS `RTime` (Unix seconds) |
| ---: | ---: | ---: | ---: | ---: |
| 0 | −99, −1 | 946684799 | 946857600 | Omitted |
| 0 | 0 | 946684800 | Omitted | Omitted |
| 999999900 | 99 | 946684800 | 946857600 | 946684800 |
| 999999900 | 100, 101 | 946684801 | 946857600 | 946684801 |
| 854775800 | −9223372036854775808 | −8276687237 | 946857600 | Omitted |
| 145224200 | 9223372036854775807 | 10170056837 | 946857600 | 10170056837 |

AS requests use 48 hours for any nonzero renewal lifetime. TGS templates include a renewal deadline for positive durations. The managed tests also check the in-memory and encoded deadlines for both signs of a 300-year `TimeSpan` assignment beyond the signed 64-bit nanosecond range.

## Programmatic edits

```csharp
var config = KerberosConfiguration.Load(path);
config.SetDomainRealm("host.example.test", "EDITED.TEST");
config.ReplaceRealm(0, config.Realms[0] with { Name = "EDITED.TEST", Kdcs = ["edited.test:1088"] });
config.SetDefaultRealm("EDITED.TEST");
```

The Go replay loaded the same fixture, created a password client with an empty credential realm, and edited `DomainRealm["host.example.test"]`, `Realms[0].Realm`, `Realms[0].KDC[0]`, and `LibDefaults.DefaultRealm` directly. The C# test creates the client before editing as well. In both runs, the existing client's configuration section matched the current configuration JSON, and its UDP and TCP diagnostics included the endpoint in the table. Both the default realm lookup and the explicit `EDITED.TEST` lookup returned one KDC. [Go JSON capture](configuration-edits.json) [Managed checks](../ConfigurationEditTests.cs)

| Observed value | Go 1.22.2 | C# with .NET SDK 10.0.114 |
| --- | --- | --- |
| Existing client's UDP and TCP KDC before edits | `kdc.current.test:88` | `kdc.current.test:88` |
| `ResolveRealm("host.example.test.")`, default realm, first realm name | `EDITED.TEST` for all three | `EDITED.TEST` for all three |
| Config lookup and existing client's UDP and TCP KDC after edits | `edited.test:1088` | `edited.test:1088` |
| Configuration JSON after edits | 2,402 bytes | 2,402 bytes, identical to Go |
| Shallow copy made before edits, mapping / default realm / realm name / KDC | `EDITED.TEST` / `CURRENT.TEST` / `EDITED.TEST` / `edited.test:1088` | `HOST.TEST` / `CURRENT.TEST` / `CURRENT.TEST` / `kdc.current.test:88` |

Go's shallow struct copy shares the map and slice storage. Each .NET edit publishes its own snapshot. A prior `config with { }` retains the earlier property values, and captured map, realm list, and KDC list references still expose the original entries. A shallow .NET copy can share realm records and observe subsequent endpoint-order publications on those shared records. A previously read endpoint list keeps its order. `SetDomainRealm` uses the supplied key verbatim with ordinal comparison.

`SetDomainRealms(config.DomainRealms.Where(entry => entry.Key != "host.example.test"))` removes the explicit host mapping and exposes the `.example.test` fallback. `SetRealms` accepts an ordered sequence and preserves duplicate names. The last matching realm supplies the KDC and the first supplies the password server. `SetDefaults` accepts an edited defaults record, including a new default realm. Each setter publishes its own value atomically. [Managed checks](../ConfigurationEditTests.cs)

For both collections, `null` in a setter or initializer matches Go `nil` and emits JSON `null`. An empty realm list emits `[]`, and an empty domain map emits `{}`. Either getter returns an empty collection for nil. A `with` copy preserves the JSON state of each field it inherits. `SetDomainRealm` creates a map when the current value is nil. [Managed checks](../ConfigurationEditTests.cs)

The Go replay exercises insertion, reordering, removal, a default change, and all four combinations of nil and empty collections. The managed checks compare the JSON digests and verify the existing client's diagnostic configuration section, reported endpoints, and missing-KDC errors. [Go oracle](configuration_replacements_oracle.go) · [Replay output](configuration-replacements.txt)

## Encryption names and IDs

Go initializes the three default ID lists to `[18,17,23]`. Parsing retains the configured names in order, resolves supported names and aliases in order, and produces nil when none resolve. Name and ID fields are independent once Go returns the configuration. In .NET, an explicit ID property assignment makes that list independent of subsequent name edits. To preserve a parsed or default ID list while editing the names, assign the original ID property value in the same `with` expression. Explicit null and empty lists encode as `null` and `[]` in configuration JSON. Numeric edits preserve order, duplicates, and unknown signed IDs. [Pinned configuration source](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config/krb5conf.go)

Standalone AS factories use the initial IDs. `KdcRequest.CreateTgsRequestTemplate` constructs an ordinary TGS body using the service IDs before credentials are supplied. The permitted IDs are represented in configuration JSON. The seven fixture rows compare all six JSON lists and the AS and TGS bodies after fixing the nonce and time. `KerberosClient` generates requests with supported profiles in the configured order, and its exchange APIs require a supported profile in a caller-supplied request. [Pinned request source](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/KDCReq.go) [Go oracle](configuration_enctypes_oracle.go) [Managed checks](../ConfigurationEnctypeTests.cs)

## Input decoding and line boundaries

Go's default scanner splits on LF, removes one trailing CR from each token, and keeps the UTF-8 BOM as input. `Load` now restores a UTF-8 BOM consumed by `StreamReader`. The managed parser applies the same line boundaries to strings and character streams. Readers that supply only `ReadLine()` can still pass pre-split lines. `Load` continues to decode BOM-marked UTF-16 and UTF-32 files in either byte order. `Parse(TextReader)` uses the characters supplied by the caller's reader, so a reader that consumes a BOM during decoding determines whether that character reaches the parser. [Go scanner](https://github.com/golang/go/blob/go1.22.2/src/bufio/scan.go) [.NET StreamReader](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Private.CoreLib/src/System/IO/StreamReader.cs) [Managed input tests](../ConfigurationInputTests.cs)

The four pinned Go entry points and the three managed entry points were compared on the sections fixture with LF, CRLF, and CR-only input, each with and without a leading UTF-8 BOM. Two mixed cases included LF, CRLF, an embedded CR in a Unicode value, a trailing CR at EOF, and repeated `[realms]` headers. A comment containing CR kept the adjacent headers at the same logical line position. Adding a blank line moved the next header and cleared the realms. All eight cases returned matching JSON and no warnings. The managed tests also exercise one-character reads and BOM-marked UTF-16 and UTF-32 files. [Managed input tests](../ConfigurationInputTests.cs)

The default scan accepts a line whose LF occupies byte 65,536. A preceding CR consumes one byte of that allowance. For an unterminated line, up to 65,535 bytes are accepted at EOF or after a read failure. The managed reader counts the UTF-8 bytes of its characters, including a restored UTF-8 BOM on file loads and multibyte characters split across reads. Readers implementing only `ReadLine()` are checked on the content those readers return. [Go scanner](https://github.com/golang/go/blob/go1.22.2/src/bufio/scan.go) [Managed input tests](../ConfigurationInputTests.cs)

An `IOException` during reading ends the default scan and lets the parser consume a buffered final line within the limit. Fatal configuration syntax still throws `KerberosConfigurationException` with kind `Invalid`. File-open failures use .NET I/O exceptions, and cancellation and unexpected reader exceptions propagate. Custom token sequences signal scanner completion by ending enumeration. Exceptions thrown by those sequences propagate to the caller. [Managed input tests](../ConfigurationInputTests.cs)

The warning uses Go's case-sensitive lowercase `v4_` substring check on realm body lines after comments are removed. It reports `v4 configurations are not supported` through `out warning` when parsing succeeds. An incomplete realm yields no realm or warning. A warning from a complete realm persists if a later section replaces the realm list. [Pinned configuration source](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config/krb5conf.go) [Managed input tests](../ConfigurationInputTests.cs)

## Invalid configuration diagnostics

The public parsers report the first fatal error with the pinned Go section wrapper, including the spelling `domaain_realm`. A malformed domain mapping includes the uncommented line with its surrounding whitespace. The libdefaults and realm diagnostics use the trimmed line. Realm openers and unmatched closing braces have their own diagnostics, and a realm body is validated when the outer block closes. [Pinned configuration source](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/config/krb5conf.go)

The [Go oracle](configuration_errors_oracle.go) compares `NewFromString` with `NewFromReader` for the [diagnostic fixtures](configuration-errors.txt). Managed checks compare both `Parse` overloads, `Load`, and `ParseTokens` with those messages. The cases cover boolean failures, integer syntax and range precedence, UTF-8 hex errors, and both duration error forms. The managed parser retains `FormatException` or `OverflowException` as the inner exception when a setting's value fails to parse. The standalone `ParseDuration` retains its .NET exception types. [Managed checks](../ConfigurationInputTests.cs)

### Empty address and endpoint lists

Pinned Go and the managed package serialize an unspecified `ExtraAddresses`, `AdminServer`, `KDC`, `KPasswdServer` or `MasterKDC` as JSON `null` and an explicitly empty list as `[]`. The managed properties return non-null empty lists in either case. Assign `null` in an initializer or `with` expression to restore the unspecified state. The NuGet consumer compares all 32 combinations with the pinned oracle through record copies and edits to a reusable configuration. [Go oracle](configuration_empty_lists_oracle.go) [Oracle output](configuration-empty-lists.txt) [NuGet consumer](../../packaging/KerberosConsumer.cs)

Parsing leaves the lists unspecified when there are no corresponding realm directives or no valid extra IP addresses. A blank realm endpoint directive contributes one entry, and parsed admin servers still supply password endpoints when the password directive is absent. Programmatic admin fallback supplies lookup results without changing the password list in JSON. [Managed JSON tests](../ConfigurationJsonTests.cs) [Endpoint ordering tests](../ConfigurationEndpointOrderTests.cs)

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
GOTOOLCHAIN=go1.22.2 go -C "$gokrb5/v8" run -mod=readonly "$reference/configuration_enctypes_oracle.go"
GOTOOLCHAIN=go1.22.2 go -C "$gokrb5/v8" run -mod=readonly "$reference/configuration_empty_lists_oracle.go" \
  | diff -u "$reference/configuration-empty-lists.txt" -
GOTOOLCHAIN=go1.22.2 go -C "$gokrb5/v8" run -mod=readonly "$reference/configuration_errors_oracle.go" \
  | diff -u "$reference/configuration-errors.txt" -
GOTOOLCHAIN=go1.22.2 go -C "$gokrb5/v8" run -mod=readonly "$reference/configuration_replacements_oracle.go" \
  "$reference/configuration-sections.conf" | diff -u "$reference/configuration-replacements.txt" -
git -C "$gokrb5" archive 47cd2e7744531465a983bf457bac38e6ad8f4684 v8 | tar -x -C "$probe_dir"
cp "$reference/configuration_request_lifetimes_oracle_test.go" "$probe_dir/v8/messages/"
GOWORK=off GODEBUG=asynctimerchan=0 GOTOOLCHAIN=go1.26.0 go -C "$probe_dir/v8" test -mod=readonly \
  -run '^TestConfigurationRequestLifetimes$' -count=1 -v ./messages \
  | sed -n 's/^lifetime //p' | diff -u "$reference/configuration-request-lifetimes.txt" -
```
