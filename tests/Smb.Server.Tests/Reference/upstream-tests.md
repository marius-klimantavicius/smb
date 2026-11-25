# Pinned go-smb-server test inventory

This is the go-smb-server part of the [phase 5 case accounting][plan] at [d07dc723a2926177b4bc20c806d95cb2c3b1c70a][upstream]. On Linux amd64 with Go 1.26.0, a clean Git archive passed 38 tests with default tags and 40 with `-tags integration`, with zero failures or skips in both runs. The JSON results contained zero slash-qualified test names, and the archived test sources contain no `t.Run` calls. The inline FILETIME and UTF-16 loops are accounted for below. `smb/server/mem_vfs_test.go` contains the in-memory test backend. The rest of the repository, including the examples, contributes no additional test cases at this pin.

| Go package | Default tests | Tests with `integration` | Upstream tests replayed against C# | Benchmarks |
| --- | ---: | ---: | ---: | ---: |
| `smb/encryption` | 3 | 3 | 0 | 3 |
| `smb/kerberos` | 9 | 9 | 0 | 0 |
| `smb/ntlmssp` | 3 | 3 | 0 | 0 |
| `smb/server` | 11 | 13 | 10 | 0 |
| `smb/signing` | 4 | 4 | 0 | 3 |
| `smb/wire` | 8 | 8 | 0 | 5 |
| **Total** | **38** | **40** | **10** | **11** |

The differential runner passed from a pristine checkout at the pin using .NET SDK 10.0.114. **Replay** means the upstream Go request and assertion code ran against a managed TCP listener with the setup substitutions described below. **Vector** means a managed assertion consumes expected bytes from a published fixture or Go oracle. **Managed** means a C# assertion exercises the corresponding behavior. **Partial** means an upstream input, assertion, or entry point still lacks equivalent evidence. The seven Release executables for Wire, Cryptography, Authentication, Server.Vfs, Host, Server and standalone Kerberos also passed their default checks. The environment-gated managed KDC checks are existing evidence from the [interop record][live-kdc] and were outside this run.

From the port repository root, set `pinned_checkout` to a pristine Git checkout at the pin. The archive excludes working-tree oracle files. The replay uses a checkout because the script checks `HEAD` before applying its temporary overlays.

```sh
archive=$(mktemp -d)
git -C "$pinned_checkout" archive d07dc723 | tar -x -C "$archive"
(cd "$archive" && GOTOOLCHAIN=go1.26.0 go test -count=1 -json ./...) > "$archive/default.json"
(cd "$archive" && GOTOOLCHAIN=go1.26.0 go test -count=1 -json -tags integration ./...) > "$archive/integration.json"
bash tests/Smb.Server.Tests/compare-pinned-go.sh "$pinned_checkout"
```

## Server protocol and reference client

For the six `TestEndToEnd_*` cases, [the raw overlay][raw-overlay] redirects the Go client to the test executable's [managed guest listener][managed-fixture]. The upstream tests use a Go in-memory backend. The runner uses `LocalBackend`, seeds disk files where required, and changes the notification trigger to a filesystem write. The two [`integration` tests][integration-tag] reach the managed host's `ntlm-auth` and `encrypted` modes with the pinned go-smb2 client. The [Kerberos overlay][kerb-overlay] redirects the connection to `kerberos-auth` and adds `TestWriteSmbHostFixtureKeytab` to provision the synthetic keytab. That setup helper contributes zero upstream cases. [Runner selections and fixture setup][runner]

| Upstream test | Assertions and managed evidence |
| --- | --- |
| [`TestEndToEnd_Negotiate`][e2e-neg] | **Replay.** Offers SMB 3.0.2 and checks response command and success. Managed `Authentication` also asserts selected dialect, credits, signing mode and advertised I/O limits. [Managed authentication][managed-auth] |
| [`TestEndToEnd_FullConversation`][e2e-conversation] | **Replay.** Checks guest setup, disk share type, successful `CREATE`, `WRITE`, `READ` of `hello`, and `CLOSE`. Pre-seeded `test.txt` makes `FILE_OPEN_IF` exercise the existing-file branch. Managed `Files` also checks writes and offset reads, using `FILE_OVERWRITE_IF` for creation. [Managed file checks][managed-files] |
| [`TestEndToEnd_QueryDirectory`][e2e-directory] | **Replay.** Opens the root, lists `*` and decodes exactly two records. The Go test asserts the count. Managed `Files` asserts a matching name, continuation to `STATUS_NO_MORE_FILES`, and restart. [Managed directory checks][managed-dir] |
| [`TestEndToEnd_QueryInfoAndDeleteOnClose`][e2e-query] | **Replay.** Uses pre-seeded `qinfo.txt`, checks `FILE_BASIC_INFORMATION` is at least 40 bytes, sets delete disposition, closes and expects reopening to fail. Managed `Files` also confirms removal on disk and that a second close fails with `STATUS_INVALID_HANDLE`. [Managed file checks][managed-files] |
| [`TestEndToEnd_LockConflict`][e2e-lock] | **Replay.** Opens pre-seeded `locktest.txt` twice, acquires an exclusive byte range, gets `STATUS_LOCK_CONFLICT` on the second handle, unlocks and successfully retries the exclusive lock. Managed `Locks` exercises an oplock break and a shared lock after unlock. [Managed lock checks][managed-lock] |
| [`TestEndToEnd_ChangeNotify`][e2e-notify] | **Replay.** Requires `STATUS_PENDING` and a final success with the same async ID and a nonempty body after adding a file. The overlay writes into the disk share. Managed `Notifications` asserts the added filename and action, async flag and credits, then checks cancellation and tree disconnect. [Managed notification checks][managed-notify] |
| [`TestIntegration_ReferenceClient`][integration-reference] | **Replay, `integration` tag.** Real go-smb2 NTLMv2 negotiation and setup, mount, create, write, close, reopen, exact readback, exact stat size and nonempty directory listing. The deferred remove, unmount and logoff discard their return values. [NTLM host and tagged runner][runner-hosts] |
| [`TestIntegration_Encrypted`][integration-encrypted] | **Replay, `integration` tag.** NTLMv2 setup on the encryption-required host followed by mount, file create, write, close, reopen and exact readback. The Go case asserts the workflow and payload. The managed host requires encryption and the connection enforces it after session setup. [Host option][host-encryption] [Connection enforcement][server-encryption] |
| [`TestKerberosE2E_SessionSetupAndSigning`][kerb-e2e] | **Replay.** Synthetic Go Kerberos ticket, successful session setup with a nonzero ID, successful tree connect signed with the ticket-derived key, and rejection of a tree connect signed with a different key. This demonstrates session key use on the wire. [Kerberos host and runner][runner-hosts] |
| [`TestKerberosE2E_RejectsBadToken`][kerb-e2e-reject] | **Replay.** The original negative session-setup assertion expects `STATUS_LOGON_FAILURE`. [Managed status translation][server-logon] |

The port-owned [`TestPortNotifyDirectoryChanges`][port-notify] also passed in the replay. Its seven named subtests are `addition-with-zero-filter`, `removal-with-directory-filter`, `size-change`, `size-ignored-before-addition`, `exact-capacity`, `short-by-one`, and `zero-capacity`. They check interim and final status, async IDs, credit grants and exact response bodies. The fixture and its seven results are additional to the 40 upstream cases.

## Server teardown

These three upstream functions run against the Go server. The C# executable exercises lifecycle through the managed public server API. The [managed lifecycle measurement][lifecycle] also passed during this review. Each of its four measured batches went from 12 open VFS handles and 33 additional Linux socket descriptors to zero of each after teardown. After collection, zero of 29 tracked fixture objects remained reachable in each batch. [Measurement method][performance]

| Upstream test | Assertions and managed evidence |
| --- | --- |
| [`TestNoLeakOnDisconnect`][leak-disconnect] | **Managed, with a different workload and resource metric.** Go opens and closes five bare TCP connections and waits for the goroutine count to return within two of baseline. Managed `Cleanup` disconnects a guest with a VFS handle and a pending notification, then awaits the backend close and asserts zero open handles. The optional lifecycle batches also sample sockets and object reachability after teardown with idle and active sessions. [Managed cleanup][managed-cleanup] [Lifecycle measurement][lifecycle] |
| [`TestNoLeakOnGracefulShutdown`][leak-shutdown] | **Managed, with a different resource metric.** Go stops its test accept loop, then checks the same goroutine allowance. Managed `Cleanup` disposes the running server with a handle still open and checks the handle count and bound endpoint. Optional batches include server-first teardown while client connections are open. [Managed cleanup][managed-cleanup] [Lifecycle measurement][lifecycle] |
| [`TestShutdownClosesListener`][leak-listener] | **Managed.** Go calls public `Shutdown` and waits for `ListenAndServe` to return. Managed `ListenerShutdown` checks accept-loop completion through the listener-close exception, cleared endpoint, continuing I/O on an existing session, and disposal of its handle. `ListenAddresses.CheckLoopbackAsync` also checks restart and cancellation. [Managed shutdown][managed-shutdown] [Listener restart][managed-listen] |

## Kerberos acceptor

The SMB adapter delegates to `KerberosService.Accept`, maps `KerberosException` to `LogonFailedException`, and passes back the username, realm, key and output token. The Go `smb/kerberos` unit tests call the upstream acceptor directly. Managed comparisons use the standalone service, the environment-gated SMB adapter PAC fixture, and the two SMB replays above. [SMB adapter][adapter] [Standalone service][kerb-service] [Optional SMB PAC test][adapter-pac]

| Upstream test | Assertions and managed evidence |
| --- | --- |
| [`TestAuthenticator_AcceptSuccess`][kerb-success] | **Managed, live KDC, plus replay of key use.** The Go test compares username, realm and every ticket-key byte. The managed live KDC test compares username, realm and key bytes from a wrapped token with the same service used by the adapter. The optional PAC test checks the adapter username and key. The offline SMB replay corroborates key use through signing. [Live acceptance][managed-kerb-live] [SMB PAC test][adapter-pac] |
| [`TestAuthenticator_AcceptUsesInitiatorSubkey`][kerb-subkey] | **Managed, live KDC.** Go contrasts the key without a subkey against the distinct 32-byte key with one. The managed live test compares each exported key to its corresponding initiator value, using a wrapped ticket-key exchange and a raw subkey exchange. The two offline SMB replays use the ticket-key path. [Live key checks][managed-kerb-live] [Managed key selection][kerb-result] |
| [`TestAuthenticator_OutputTokenIsAcceptCompleted`][kerb-output] | **Partial.** Go decodes the output of a successful accept and checks `NegTokenResp` with `accept-completed`. The managed codec test encodes and decodes that response and checks its exact bytes. The service constructs it and the adapter passes it through, while the Go Kerberos SMB replay checks session status and ID. The mapped tests leave the successful acceptor's returned token undecoded. [Managed codec assertion][managed-spnego] [Service result][kerb-result] |
| [`TestAuthenticator_RejectsGarbage`][kerb-garbage] | **Partial.** The offline standalone service asserts `MessageType` for invalid input. The SMB replay asserts `STATUS_LOGON_FAILURE` for the Go fixture's nonempty input. The Go unit also checks nil input for `ErrLogonFailed`. There is no matching empty-input assertion at the managed SMB adapter. [Managed rejection checks][managed-kerb-reject] [SMB adapter][adapter] |
| [`TestAuthenticator_RejectsNTLMMech`][kerb-ntlm] | **Partial.** Go passes an NTLM SPNEGO exchange to its Kerberos-only acceptor and expects logon failure. The standalone codec checks an unsupported GSS mechanism and the managed Kerberos service requires a Kerberos AP request. A direct managed adapter assertion for this NTLM/Kerberos mechanism mismatch is missing. [Managed mechanism checks][managed-spnego] [Service token handling][kerb-service] |
| [`TestAuthenticator_RejectsTamperedToken`][kerb-tamper] | **Partial.** Go checks logon failure for a changed Kerberos token. Managed verification maps encrypted exchange errors to `BadIntegrity`, and the live strict-PAC test also asserts `BadIntegrity` for a different condition. The mapped managed assertions lack this acceptor case. [Integrity handling][kerb-integrity] [Live PAC test][managed-kerb-live] |
| [`TestAuthenticator_RejectsWrongKeytab`][kerb-keytab] | **Managed at the service boundary.** Go checks logon failure with a keytab for a different principal. The offline managed test feeds a real Go-derived GSS AP request to a keytab lacking the matching key and asserts `NoKey`. The SMB adapter translates that exception to logon failure. [Managed keytab mismatch][managed-kerb-reject] [SMB adapter][adapter] |
| [`TestAuthenticator_RejectsExpiredTicket`][kerb-expired] | **Partial.** Go expects logon failure for a ticket already expired by one hour. Managed verification checks end time against the clock and skew, but the mapped C# suite has no acceptor assertion with an expired ticket. The live client-side cache expiry check exercises a separate path. [Service expiry check][kerb-expiry] [Client cache assertion][managed-cache-expiry] |
| [`TestAuthenticator_RawKRB5Token`][kerb-raw] | **Managed, live KDC.** Go accepts an unwrapped Kerberos GSS token and checks the identity. The managed live test accepts an unwrapped subkey-bearing token and checks its exported key. Username and realm are checked on the paired wrapped exchange. The offline test also decodes and round-trips the Go-derived raw AP request. [Live raw exchange][managed-kerb-live] [Offline raw codec][managed-spnego] |

## NTLMv2, signing and encryption

The cryptographic and authentication assertions run locally in .NET. [Crypto fixture provenance][crypto-refs] [NTLM fixture provenance][auth-refs]

| Upstream test | Assertions and managed evidence |
| --- | --- |
| [`TestNTLMv2Handshake`][ntlm-good] | **Managed and vector.** Go starts its acceptor at the authenticate leg and checks username and a 16-byte session key. The managed test uses the public acceptor across both legs, checks username and domain, and compares the session-key bytes. It also checks raw NTLM key agreement. The injected Go `TestPortAuthServerOracle` uses the upstream test's client helper and supplies challenge/completion vectors. [Managed NTLM exchange][managed-ntlm] [Go vector producer][ntlm-oracle] |
| [`TestNTLMv2WrongPassword`][ntlm-bad] | **Managed.** Go expects an error from the authenticate leg with the wrong password. The managed exchange asserts `LogonFailedException`. [Managed wrong-password check][managed-ntlm-bad] |
| [`TestNTOWFv2KnownVector`][ntlm-key] | **Vector, with different inputs.** Despite the name, Go asserts 16-byte length, repeatability and a different result for a different password. The C# suite asserts an exact 16-byte Go server value for one synthetic credential tuple. The upstream repeat and alternate-password assertions are absent from that managed check. [Managed response-key check][managed-ntlm] [Go vector producer][ntlm-oracle] |
| [`TestCMACSubkeys`][cmac-subkeys] | **Partial.** Go asserts RFC 4493 K1 and K2 independently. Managed CMAC tests exercise the exact empty and full-block tags that use K2 and K1, plus incremental cases. The subkeys themselves have no direct assertion. [Managed CMAC tests][managed-cmac] [Managed subkey derivation][managed-cmac-code] |
| [`TestCMACEmptyMessage`][cmac-empty] and [`TestCMACOneBlock`][cmac-block] | **Vector.** Both exact RFC 4493 tags are checked against `AesCmac.HashData` with the same key and messages. [Managed CMAC tests][managed-cmac] |
| [`TestSignVerifyRoundTrip`][cmac-sign] | **Managed and vector.** Go requires a nonzero signature, rejects changed data and accepts the restored signed bytes. Managed `TestSignatures` verifies a pinned Go-client signed packet, rejects changed data, and signs and verifies its own packet. It also checks emitted signature bytes against CMAC over the same data for multiple lengths. [Managed signature checks][managed-sign] |
| [`TestCCMRFC3610Vector1`][ccm-rfc] | **Partial.** Go checks the RFC 3610 ciphertext and in-place recovery of the plaintext. Managed `TestCcm` tests in-place recovery with independent Go output vectors across nonce, tag and AAD sizes. `TestTransforms` checks a same-buffer decrypt and exact CCM bytes from the pinned Go server. The exact RFC 3610 input and expected ciphertext are absent from the managed suite. [Managed CCM checks][managed-ccm] [Managed transform checks][managed-transform] |
| [`TestCCMTamperFails`][ccm-tag] | **Managed.** The managed CCM fallback test checks `AuthenticationTagMismatchException` and destination clearing after a tag mismatch. The server transform assertion also requires rejection and checks that unauthenticated plaintext was withheld. [Managed CCM tag assertion][managed-ccm-tag] [Managed transform tag assertion][managed-transform-tag] |
| [`TestSealOpenRoundTrip`][ccm-roundtrip] | **Managed and vector.** `TestTransforms` uses the same payload and checks a Go server CCM transform byte for byte with a different key, session ID and fixed nonce. Managed server `Open` recovers the payload in place and separate cases round-trip empty and bulk messages using generated nonces. [Managed transform checks][managed-transform] [Go server transform oracle][transform-oracle] |

## Wire codecs

[`generate-vectors.go`][wire-generator] invokes the pinned Go package to produce [`go-wire-vectors.txt`][wire-vectors]. `Vector` compares the entire managed output including the existing prefix. Managed parse assertions call the C# codecs directly. [Vector assertion][wire-vector-check]

| Upstream test | Assertions and managed evidence |
| --- | --- |
| [`TestHeaderRoundTrip`][wire-header] | **Vector and managed.** The `header` vector uses the upstream header fields and checks all encoded bytes, including size and protocol ID. Managed decoding asserts the response flag, tree ID, message ID and session ID. The codec test leaves decoded command, full flags and credit implicit. Managed protocol tests separately check negotiated credits and response flags. [Managed header assertions][managed-header] [Managed negotiate checks][managed-auth] |
| [`TestHeaderBadProtocolId`][wire-bad-header] | **Managed.** `Header.Parse` rejects a header with a different protocol ID and the codec test asserts the wire error. [Managed header assertions][managed-header] |
| [`TestNegotiateRequestParse`][wire-neg-request] | **Managed.** The parser checks the same ordered offers of SMB 2.0.2, 2.1 and 3.0.2 from the same request shape. [Managed request assertions][managed-neg-request] |
| [`TestNegotiateResponseRoundTrip`][wire-neg-response] | **Vector.** Go checks the security-buffer offset, length and payload. The `negotiate-302` vector compares the complete encoded reply with a different security buffer, checking all three properties. [Managed response vector][managed-neg-response] [Go response producer][wire-generator] |
| [`TestFiletimeRoundTrip`][wire-filetime] | **Managed.** Covers the same three instants (2024, 2035 with 500 ns, and the Unix epoch) and both zero mappings. The managed suite additionally checks two Go vectors for wrapping and sub-tick behavior. [Managed FILETIME assertions][managed-filetime] |
| [`TestAppendFileDirInfo`][wire-directory] | **Vector.** Same `hello.txt` and `b.txt` records, attributes and size. Full-byte comparison checks both next-entry offsets and the first UTF-16 name. [Managed directory vector][managed-wire-dir] [Go directory producer][wire-gen-dir] |
| [`TestUTF16RoundTrip`][wire-utf16] | **Managed and vector.** Round-trips all five upstream strings, which include empty text, ASCII, Japanese and a backslash path. Two additional vectors cover supplementary characters. [Managed UTF-16 assertions][managed-utf16] |
| [`TestCreateRequestParse`][wire-create] | **Managed.** Checks the same `FileOpenIf` and `dir/file.txt` fields, with a different valid filename offset. [Managed CREATE assertions][managed-create] |

## Benchmarks

All 11 archived benchmarks executed with `GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^$' -bench . -benchtime=1x ./smb/encryption ./smb/signing ./smb/wire`. That single iteration verifies enumeration and basic execution. The managed evidence below is functional coverage and existing end-to-end measurements. Matching paired microbenchmarks for these case definitions remain open. [Performance results and budgets][performance]

| Upstream benchmarks | Managed evidence |
| --- | --- |
| [`BenchmarkSeal`][bench-seal] and [`BenchmarkOpen`][bench-open] | Go measures 4 KiB CCM transforms and includes resetting the ciphertext buffer in `Open`. `TestTransforms` checks CCM seal and open behavior. The encrypted loopback workload measures the full SMB file transfer. [Managed CCM transform checks][managed-transform] [Performance results][performance] |
| [`BenchmarkDeriveKey`][bench-encryption-key] and [`BenchmarkDeriveSigningKey`][bench-signing-key] | Go times the server encryption KDF and the signing KDF. Managed `TestKeyDerivation` checks server encryption bytes and uses the signing KDF in `TestSignatures` with a known signed packet. [Managed KDF checks][managed-kdf] [Managed signing checks][managed-sign] |
| [`BenchmarkSign`][bench-sign] and [`BenchmarkVerify`][bench-verify] | Go measures 256-byte CMAC packets. The managed signature assertions cover several packet sizes and the performance doc defines a 256-byte allocation budget. The managed framing row at 256 bytes measures transport. [Managed signing checks][managed-sign] [Performance budgets][perf-budgets] |
| [`BenchmarkHeaderEncode`][bench-header-encode], [`BenchmarkHeaderParse`][bench-header-parse] and [`BenchmarkReadResponseAlloc`][bench-read] | Go measures reusable header encode and parse plus allocation of a 4 KiB read-response body in a reused destination. Managed tests check exact header encodings, parse fields and read-response allocation and count adjustment against Go vectors. [Managed header checks][managed-header] [Managed read-response vector][managed-wire-read] |
| [`BenchmarkUTF16FromBytes`][bench-utf-from] and [`BenchmarkUTF16ToBytes`][bench-utf-to] | Go measures the two conversion directions for a short ASCII filename. The managed checks round-trip strings and compare UTF-16 vectors. [Managed UTF-16 assertions][managed-utf16] |

## Follow-up priorities

1. **Cover creation in the in-memory replay.** `FullConversation`, `QueryInfoAndDeleteOnClose` and `LockConflict` open initially absent files in the upstream memory fixture. The managed runner pre-seeds those names. Both pinned and managed disk backends require an existing file for non-append `OpenIf`, and the managed VFS executable explicitly checks that behavior. The managed host's `MemoryBackend` has the missing-file create branch, so an in-memory replay would exercise it while preserving the pinned disk behavior. The managed memory backend's direct tests currently use `OpenIf` for directories and `Create` for new regular files. [Upstream memory fixture][go-mem] [Upstream disk modes][go-disk] [Managed disk tests][managed-disk] [Managed memory implementation][managed-mem] [Managed memory tests][managed-mem-tests]
2. **Complete offline keytab acceptance assertions.** Use local synthetic tickets to assert the actual returned accept-completed token and identity, the initiator subkey on a wrapped exchange, expiry with a fixed clock, and adapter error mapping for a wrong keytab or mismatched mechanism. The current offline replay covers ticket-key signing and one negative session setup, and the existing C# acceptor has the runtime paths for key selection and expiry. [Replay cases][runner-hosts] [Managed service expiry][kerb-expiry] [Managed service result][kerb-result] [SMB adapter][adapter]
3. **Close small assertion gaps.** The wire test can assert decoded command, full flags and credit on the existing header vector. The crypto check can use the exact RFC 3610 input. The NTLM check can directly exercise repeatability and password sensitivity with the upstream tuples. [Wire test][managed-header] [RFC case][ccm-rfc] [NTLM case][ntlm-key]
4. **Pair the benchmark workloads where component budgets matter.** The existing signed and encrypted loopback measurements include storage, request processing and transport. A matching microbenchmark is needed to attribute changes to 256-byte signing, 4 KiB transforms, KDFs or wire encoding. [Current benchmark workload and results][performance]

[plan]: ../../../PORTING-PLAN.md#phases-and-exit-gates
[upstream]: https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a
[raw-overlay]: ../compare-pinned-go.sh#L60
[managed-fixture]: ../Program.cs#L17
[integration-tag]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/integration_test.go#L1
[kerb-overlay]: ../compare-pinned-go.sh#L88
[runner]: ../compare-pinned-go.sh#L142
[runner-hosts]: ../compare-pinned-go.sh#L158
[managed-auth]: ../Program.cs#L57
[managed-files]: ../Program.cs#L112
[managed-dir]: ../Program.cs#L141
[managed-lock]: ../Program.cs#L166
[managed-notify]: ../Program.cs#L243
[managed-cleanup]: ../Program.cs#L293
[managed-shutdown]: ../Program.cs#L316
[managed-listen]: ../ListenAddresses.cs#L78
[lifecycle]: ../LifecycleMeasurements.cs#L82
[adapter-pac]: ../KerberosAdapterTests.cs#L8
[port-notify]: change_notify_test.go#L20
[e2e-neg]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/e2e_test.go#L88
[e2e-conversation]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/e2e_test.go#L117
[e2e-directory]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/e2e_test.go#L306
[e2e-query]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/e2e_test.go#L398
[e2e-lock]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/e2e_test.go#L487
[e2e-notify]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/e2e_test.go#L562
[integration-reference]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/integration_test.go#L66
[integration-encrypted]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/integration_test.go#L139
[kerb-e2e]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/kerberos_e2e_test.go#L111
[kerb-e2e-reject]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/kerberos_e2e_test.go#L159
[leak-disconnect]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/leak_test.go#L66
[leak-shutdown]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/leak_test.go#L83
[leak-listener]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/leak_test.go#L91
[kerb-success]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L121
[kerb-subkey]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L149
[kerb-output]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L173
[kerb-garbage]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L197
[kerb-ntlm]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L208
[kerb-tamper]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L226
[kerb-keytab]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L238
[kerb-expired]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L252
[kerb-raw]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos_test.go#L291
[ntlm-good]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/ntlmssp/server_test.go#L93
[ntlm-bad]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/ntlmssp/server_test.go#L121
[ntlm-key]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/ntlmssp/server_test.go#L138
[cmac-subkeys]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing/signing_test.go#L19
[cmac-empty]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing/signing_test.go#L36
[cmac-block]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing/signing_test.go#L47
[cmac-sign]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing/signing_test.go#L58
[ccm-rfc]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/encryption/ccm_test.go#L9
[ccm-tag]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/encryption/ccm_test.go#L35
[ccm-roundtrip]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/encryption/ccm_test.go#L51
[wire-header]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L9
[wire-bad-header]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L41
[wire-neg-request]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L50
[wire-neg-response]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L74
[wire-filetime]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L99
[wire-directory]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L120
[wire-utf16]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L141
[wire-create]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/wire_test.go#L150
[bench-seal]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/encryption/bench_test.go#L7
[bench-open]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/encryption/bench_test.go#L23
[bench-encryption-key]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/encryption/bench_test.go#L45
[bench-sign]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing/bench_test.go#L7
[bench-verify]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing/bench_test.go#L25
[bench-signing-key]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/signing/bench_test.go#L43
[bench-header-encode]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/bench_test.go#L7
[bench-header-parse]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/bench_test.go#L25
[bench-read]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/bench_test.go#L41
[bench-utf-from]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/bench_test.go#L51
[bench-utf-to]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/bench_test.go#L59
[go-mem]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/mem_vfs_test.go#L33
[go-disk]: https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/vfs/vfs.go#L195
[adapter]: ../../../src/Smb.Server/KerberosAuthentication.cs#L9
[kerb-service]: ../../../src/Kerberos/KerberosService.cs#L50
[kerb-expiry]: ../../../src/Kerberos/KerberosService.cs#L76
[kerb-result]: ../../../src/Kerberos/KerberosService.cs#L124
[kerb-integrity]: ../../../src/Kerberos/KerberosService.cs#L135
[host-encryption]: ../../../src/Smb.Host/Program.cs#L138
[server-encryption]: ../../../src/Smb.Server/ServerConnection.cs#L166
[server-logon]: ../../../src/Smb.Server/ServerCommands.cs#L166
[managed-mem]: ../../../src/Smb.Host/MemoryBackend.cs#L24
[managed-cmac-code]: ../../../src/Smb.Cryptography/Cmac.cs#L42
[managed-disk]: ../../Smb.Server.Vfs.Tests/Program.cs#L34
[managed-mem-tests]: ../../Smb.Host.Tests/Program.cs#L14
[managed-spnego]: ../../Kerberos.Tests/Program.cs#L224
[managed-kerb-reject]: ../../Kerberos.Tests/Program.cs#L361
[managed-kerb-live]: ../../Kerberos.Tests/Program.cs#L405
[managed-cache-expiry]: ../../Kerberos.Tests/KdcProfileTests.cs#L106
[managed-ntlm]: ../../Smb.Authentication.Tests/Program.cs#L23
[managed-ntlm-bad]: ../../Smb.Authentication.Tests/Program.cs#L68
[ntlm-oracle]: ../../Smb.Authentication.Tests/Reference/server/port_auth_oracle_test.go#L11
[auth-refs]: ../../Smb.Authentication.Tests/Reference/README.md
[managed-cmac]: ../../Smb.Cryptography.Tests/Program.cs#L11
[managed-sign]: ../../Smb.Cryptography.Tests/Program.cs#L59
[managed-kdf]: ../../Smb.Cryptography.Tests/Program.cs#L104
[managed-transform]: ../../Smb.Cryptography.Tests/Program.cs#L132
[managed-transform-tag]: ../../Smb.Cryptography.Tests/Program.cs#L185
[managed-ccm]: ../../Smb.Cryptography.Tests/Program.cs#L197
[managed-ccm-tag]: ../../Smb.Cryptography.Tests/Program.cs#L250
[transform-oracle]: ../../Smb.Cryptography.Tests/Reference/server/port_oracle_test.go#L10
[crypto-refs]: ../../Smb.Cryptography.Tests/Reference/README.md
[wire-generator]: ../../Smb.Wire.Tests/generate-vectors.go#L12
[wire-gen-dir]: ../../Smb.Wire.Tests/generate-vectors.go#L60
[wire-vectors]: ../../Smb.Wire.Tests/go-wire-vectors.txt
[wire-vector-check]: ../../Smb.Wire.Tests/Program.cs#L243
[managed-header]: ../../Smb.Wire.Tests/Program.cs#L17
[managed-neg-request]: ../../Smb.Wire.Tests/Program.cs#L53
[managed-neg-response]: ../../Smb.Wire.Tests/Program.cs#L42
[managed-wire-read]: ../../Smb.Wire.Tests/Program.cs#L108
[managed-create]: ../../Smb.Wire.Tests/Program.cs#L124
[managed-wire-dir]: ../../Smb.Wire.Tests/Program.cs#L202
[managed-utf16]: ../../Smb.Wire.Tests/Program.cs#L213
[managed-filetime]: ../../Smb.Wire.Tests/Program.cs#L218
[performance]: ../../performance/README.md
[perf-budgets]: ../../performance/README.md#buffer-copies-and-budgets
[live-kdc]: ../../../docs/upstream-baseline.md#kdc-and-server-tests
