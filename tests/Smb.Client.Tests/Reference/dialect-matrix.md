# Phase 3 authenticated file workflow by dialect

The managed host now completes all covered signed and encrypted file workflows with both clients. The pinned Go and Samba outcomes are retained from the historical matrix.

## Results

Each cell lists the **pinned Go client / packaged .NET client**. Both clients offered exactly the listed dialect. Every server selected it and returned `STATUS_SUCCESS` (`0x00000000`) for NEGOTIATE. NTLMv2 session setup returned `STATUS_MORE_PROCESSING_REQUIRED` (`0xc0000016`) and then a signed `STATUS_SUCCESS` on all 98 connections.

| Dialect | Policy | Pinned Go server | Managed host | Samba 4.22.10 |
| --- | --- | --- | --- | --- |
| SMB 2.0.2 (`0x0202`) | Ordinary | Tree / Setup | Pass / Pass | Pass / Pass |
| SMB 2.0.2 | Client requires signing | Tree / Setup | Pass / Pass | Pass / Pass |
| SMB 2.0.2 | Server requires signing | — | Pass / Pass | Pass / Pass |
| SMB 2.0.2 | Server requires encryption | — | — | — |
| SMB 2.1 (`0x0210`) | Ordinary | Tree / Setup | Pass / Pass | Pass / Pass |
| SMB 2.1 | Client requires signing | Tree / Setup | Pass / Pass | Pass / Pass |
| SMB 2.1 | Server requires signing | — | Pass / Pass | Pass / Pass |
| SMB 2.1 | Server requires encryption | — | — | — |
| SMB 3.0 (`0x0300`) | Ordinary | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0 | Client requires signing | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0 | Server requires signing | — | Pass / Pass | Pass / Pass |
| SMB 3.0 | Server requires encryption | Pass / Pass | Pass / Pass | Pass / Pass |
| SMB 3.0.2 (`0x0302`) | Ordinary | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0.2 | Client requires signing | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0.2 | Server requires signing | — | Pass / Pass | Pass / Pass |
| SMB 3.0.2 | Server requires encryption | Pass / Pass | Pass / Pass | Pass / Pass |
| SMB 3.1.1 (`0x0311`) | Ordinary | Tree / Setup | Pass / Pass | Pass / Pass |
| SMB 3.1.1 | Client requires signing | Tree / Setup | Pass / Pass | Pass / Pass |
| SMB 3.1.1 | Server requires signing | — | Pass / Pass | Pass / Pass |
| SMB 3.1.1 | Server requires encryption | EOF / Setup | Pass / Pass | Pass / Pass |

- **Pass** completes session setup, tree connect, create, write, seek to offset zero, read to EOF, close, delete, tree disconnect and logoff. The write count and exact readback both matched the 12 bytes of `Hello world!` (SHA-256 `c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a`). The runner checked the on-disk share after every connection and found all 98 empty. The two probes follow the upstream example's sequence and check its deferred cleanup calls explicitly. [Example mapping](../../../docs/go-smb2-internal-accounting.md#standalone-example-on-authenticated-loopback)
- **Logoff** completes every stage through the byte check, close, delete and tree disconnect. The pinned server returned a LOGOFF response with status `0x00000000` and the signed bit set. Both clients returned `invalid response error: unverified packet returned`.
- **Tree** completes client-side session setup. The Go client sends a signed TREE_CONNECT and receives a signed `STATUS_ACCESS_DENIED` (`0xc0000022`). The client returns `invalid response error: unverified packet returned`.
- **Setup** is the packaged client's rejection of the final signed SESSION_SETUP success with `invalid response error: unverified packet returned`. It sends no TREE_CONNECT.
- **EOF** completes client-side session setup. The Go client sends one encrypted TREE_CONNECT and receives no reply before `connection error: EOF`. The earlier pinned Go replay reached the same stage on both hosts. [SMB 3.1.1 encryption replay](../../performance/README.md#encryption-required-reads-and-writes)
- **—** marks an unexercised cell. SMB 2.0.2 and 2.1 precede SMB encryption. The pinned Go server has no server-side option to require signing. For any failed run, stages after the failure were unexercised.

Unencrypted file workflows returned signed `STATUS_SUCCESS` for CREATE, WRITE, CLOSE, deletion and TREE_DISCONNECT. READ returned success for the data and `STATUS_END_OF_FILE` (`0xc0000011`) at EOF. The seek is a client API result. In required-encryption runs, the final SESSION_SETUP flags were `0x0004` and the successful file exchanges used SMB transforms in both directions. The pinned Go server's successful encrypted runs ended with a plaintext, unsigned LOGOFF success. The managed host and Samba completed LOGOFF in the encrypted exchange.

## Managed session protection fix

The 2026-11-27 live and offline verifiers passed all 98 cases at `f4e150d9735bd046b1c7c8c2f675bf0bc9e62618`. The managed host completed all 36 cases through byte-verified readback, cleanup, and LOGOFF. This includes 20 previously failing cases across SMB 2.0.2, 2.1, and 3.1.1. All 62 pinned host case records matched the archived `b30b43a` capture, including every handshake audit field. Across the three hosts, 76 cases completed through LOGOFF and eight more verified the bytes and cleaned up before the pinned Go host's LOGOFF signature rejection. The pinned Go host also accounted for seven final SESSION_SETUP signature rejections, six signed TREE_CONNECT denials, and one encrypted TREE_CONNECT EOF. All 98 shares ended empty.

The 54 independent handshake audits verified HMAC-SHA256 on successful managed SMB 2.0.2 and 2.1 sessions and AES-CMAC with the transcript-derived key at SMB 3.1.1. Both directions of the first managed encrypted SMB 3.1.1 exchange authenticated with their directional AES-128-CCM keys. The server advertises SMB 3.1.1 encryption through the cipher context and sets the session encryption flag on successful authentication. Tests cover two interleaved session handshakes, rejection of an invalid signature, and disconnect on an invalid transform tag for CCM and GCM. [GSS-API authentication and key derivation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5ed93f06-a1d2-4837-8954-fa8b833c2654) · [Server protection test](../../Smb.Server.Tests/SessionProtection.cs) · [Native Samba client replay](../../../docs/interop/Linux/managed-session-protection.md)

The owned-connection capture SHA-256 was `889a653422dc2b69199124cc16ba564827a6d7abfe11394be0ab462d61898320`. A second run with the same pinned Samba packages preinstalled on the pinned Alpine base produced identical capture bytes.

The first caller-owned stream run reproduced the pinned Samba server's unsigned interim READ under SMB 3.0.2 required signing. The client rejected the response and the disposable share contained `hello.txt`. An unchanged retry passed verification, with all 49 case records and 27 handshake audits matching the managed-client subset of the owned run. The retry capture SHA-256 was `6d7b62a1cda40253fb01d165152419888c830c9951d1fb26aa87ac5a817201ee`. [Earlier interim-reply results](#integrated-client-credit-verification)

```sh
capture=$(mktemp -d)
runner=tests/Smb.Client.Tests/Reference/run-client-example.py
python3 "$runner" --matrix "$capture/owned" --verify --handshake-audit --managed-revision f4e150d
python3 "$runner" --matrix "$capture/supplied" --verify --handshake-audit --managed-revision f4e150d --supplied-stream
python3 "$runner" --verify-capture "$capture/owned/dialect-matrix.json"
python3 "$runner" --verify-capture "$capture/supplied/dialect-matrix.json"
```

## Integrated Linux verification at `20ea2e5`

On 2026-11-27, live and offline verification passed at `20ea2e55c12e4d2e0f0f585cb45fc6085e874791` on Linux x86-64 (`6.8.0-138-generic`), with .NET SDK `10.0.114`, runtime `10.0.14`, and the pinned Go peers and Samba `4.22.10-r0` described below.

| Transport | Verified cases | Handshake audits | Verified readbacks | Completed logoffs | Managed-host completions |
| --- | ---: | ---: | ---: | ---: | ---: |
| Client-owned connection | 98 | 54 | 84 | 76 | 36 of 36 |
| Caller-owned `NetworkStream` | 49 | 27 | 42 | 38 | 18 of 18 |

Every managed-host case verified the 12-byte payload, deleted the file, disconnected the tree, and logged off. All 147 disposable shares in the passing captures ended empty. All 49 caller-owned case records, including the 27 full audit records, matched the packaged-client subset of the owned capture. Both captures also matched the corresponding `f4e150d` case records after sorting the wire counters.

The first owned run matched 97 of 98 cases in both verifiers. In the packaged client’s SMB 2.0.2 case with client-required signing, Samba sent an unsigned interim `STATUS_PENDING` (`0x00000103`) on READ followed by a signed success. The client rejected the interim reply with `signing required`, leaving `hello.txt` in the disposable Samba share. All 36 managed-host cases completed on that attempt. The owned retry passed with the original signature checks and fixture settings. [Earlier Samba interim replies](#integrated-client-credit-verification)

Both Linux storage replays also passed from the same checkout. The managed host returned `STATUS_DISK_FULL` (`0xc000007f`) for `ENOSPC` and `STATUS_FILE_TOO_LARGE` (`0xc0000904`) for `EFBIG`. The replays verified the stored bytes after failed writes and successful retries on the original FileIds. [Storage fixtures](../../Smb.Server.Tests/Reference/README.md#local-volume-enospc)

Run from a checkout of `20ea2e5` using the standard fixtures.

```sh
capture=$(mktemp -d)
runner=tests/Smb.Client.Tests/Reference/run-client-example.py
revision=20ea2e55c12e4d2e0f0f585cb45fc6085e874791
python3 "$runner" --matrix "$capture/owned" --verify --handshake-audit --managed-revision "$revision"
python3 "$runner" --matrix "$capture/supplied" --verify --handshake-audit --managed-revision "$revision" --supplied-stream
python3 "$runner" --verify-capture "$capture/owned/dialect-matrix.json"
python3 "$runner" --verify-capture "$capture/supplied/dialect-matrix.json"
bash tests/Smb.Server.Tests/compare-local-volume-enospc.sh
bash tests/Smb.Server.Tests/compare-local-volume-enospc.sh --file-size-limit
```

The passing JSON capture SHA-256 values were `3afc77267f2997c5052c87283d7c81691a9b79cdaac6924bcd0b1021a703527b` (owned) and `d84cd9376c60619bcba6972c00b7d123d70ac9988fc90f9b41a2c957cd1b51d3` (caller-owned).

## Settings and verification

Before each Samba policy run, the fixture waits for a successful SMB2 NEGOTIATE reply on its published TCP port. Podman can accept connections while the container is still installing Samba. The readiness exchange uses its own connection and is excluded from the 98 recorded cases.

All runs used Direct TCP over IPv4 loopback, NTLMv2 as the fixture user `WORKGROUP\alice`, and a fresh writable local-disk `share`. The Go and managed hosts used an SMB 3.1.1 ceiling. Samba allowed SMB2_02 through SMB3_11. Ordinary and encryption runs exchanged signing-enabled mode (`0x0001`). The client-signing runs set `RequireMessageSigning` and sent `0x0002`, and the server-signing runs used the client default and received `0x0003`. Only the required-encryption profile enabled session encryption on the servers. It used AES-128-CCM for every SMB 3 dialect, with cipher ID `0x0001` in all encrypted SMB 3.1.1 NEGOTIATE replies. Separate combined signing-and-encryption settings and other SMB 3.1.1 ciphers were outside this comparison.

- Go client `hirochachacha/go-smb2 v1.1.0` at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, built with Go 1.22.2. Go server `sonroyaalmerol/go-smb-server v0.2.1-0.20260715123731-d07dc723a292` at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, built with Go 1.26.0. The launcher uses the public server options for dialect and encryption. [Module ZIP hashes](../../../docs/upstream-baseline.md#source-integrity) · [Go launcher](dialect-server.go)
- Managed host and packages built in Release from `3c0b36b0bf2105ae26c4c6359777a25697a87b70`, .NET SDK 10.0.114 and runtime 10.0.14. The consumer restored `Smb.Client` and its four dependencies from a fresh local NuGet feed. A second run at `47257f2` reproduced the historical matrix, including 20 managed-host failures corrected in the current table.
- Samba `samba-server` and `samba-common-tools` at `4.22.10-r0` on `docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2`, with Podman 3.4.2. The harness ran on Linux x86-64 and ext4 with Python 3.12.3.

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --matrix /tmp/smb-dialect-matrix --verify --legacy-managed-baseline --managed-revision 47257f2
```

The output directory must be new. A warm Go module cache can omit `Origin.Hash`. The runner checks the pinned ZIP SHA-256 in every run, builds from the verified ZIP, and checks the origin commit when Go reports one. [Source pins](../../../docs/upstream-baseline.md#source-integrity)

Verification requires all 98 case identities and compares completed stages, the first client error, readback byte count and SHA-256, on-disk share residue, and observed SMB exchanges. The clients check the write count before completing the `write` stage. In the JSON, a `dial` failure with a signed final SESSION_SETUP success identifies **Setup**, and a `mount` failure identifies **Tree** or **EOF** depending on the exchange and client error. Completed encrypted logoff is checked through the client result and encrypted transform counts. A mismatch exits nonzero and reports the affected cases and fields, with the capture and server logs available for review. [Runner and baseline](run-client-example.py)

Use `--verify-capture` to verify a saved capture offline. Pass `--legacy-managed-baseline` when verifying a capture at an earlier managed revision.

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --legacy-managed-baseline --verify-capture /tmp/smb-dialect-matrix/dialect-matrix.json
```

For an exploratory run, use `--matrix` on its own. `--managed-revision` defaults to `HEAD` and selects a committed revision. The recorder exits successfully when it collects all cases. Run `--verify-capture` on its JSON to review per-case differences from the current managed expectations and pinned host baselines.

## Session setup and tree connect at SMB 2.0.2, 2.1 and 3.1.1

At managed revision `5a3f19ba7543522a8a0fb755f69ad298e6b0153c`, the full matrix again recorded 56 passes, eight LOGOFF failures, 17 client-side SESSION_SETUP failures, 15 signed TREE_CONNECT denials and two TREE_CONNECT EOFs. The handshake audit covered all 54 cases at these three dialects, including 20 passing Samba controls. Each project host, proxy and published Samba port used a dynamically allocated loopback port.

Both clients advertised `0x00000044` (large MTU and encryption) and sent zero SESSION_SETUP capabilities in both legs. At SMB 3.1.1 both offered SHA-512 with a 32-byte salt and AES-128-GCM followed by AES-128-CCM. The first stable difference from Samba came from the servers' NEGOTIATE replies. The managed host matched pinned Go for the shared policies.

| NEGOTIATE response | Pinned Go and managed host | Samba 4.22.10 |
| --- | --- | --- |
| SMB 2.0.2 capabilities | `0x00000004` | `0x00000001` |
| SMB 2.1 and ordinary or signing-required SMB 3.1.1 capabilities | `0x00000004` | `0x00000007` |
| Encryption-required SMB 3.1.1 capabilities | `0x00000044` | `0x00000007`, with AES-128-CCM in the cipher context |
| SMB 3.1.1 SHA-512 context | Zero-byte salt, following the cipher context when present | 32-byte salt, preceding the cipher context when present |
| NEGOTIATE security token | Empty | 74 bytes |

The NTLMv2 proof independently verified on all 54 connections. Both project hosts returned the same 23-byte final SPNEGO response with accept-completed and the NTLM mechanism. Samba returned a 29-byte accept-completed response with a mechanism-list MIC. The project hosts also set the encryption flag on the intermediate challenge in the required-encryption profile. Samba first set it on the final success. These response differences are shared with pinned Go. The cryptographic check identifies the server's final SESSION_SETUP signature as the first difference that stops the managed client. [Go negotiation and session setup](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/dispatch.go) · [Managed negotiation and session setup](../../../src/Smb.Server/ServerCommands.cs#L98)

| Dialect and command | Pinned Go and managed host | Samba control |
| --- | --- | --- |
| SMB 2.0.2 and 2.1 final SESSION_SETUP | Signature matches SMB 3.0 AES-CMAC | Signature matches HMAC-SHA256 with the NTLM session key |
| SMB 3.1.1 final SESSION_SETUP | Signature matches SMB 3.0 AES-CMAC | Signature matches AES-CMAC with the SMB 3.1.1 transcript-derived key |
| Plaintext TREE_CONNECT | Pinned Go client signs with the negotiated dialect's key. Both servers reply `STATUS_ACCESS_DENIED` with an SMB 3.0 AES-CMAC signature. | Both clients' requests and Samba's success replies verify with the negotiated dialect's key. |
| Encryption-required SMB 3.1.1 TREE_CONNECT | Both Go-client requests authenticate with the transcript-derived client-to-server AES-128-CCM key. Each server closes the connection before replying. | Both clients' requests and Samba's replies authenticate with the transcript-derived AES-128-CCM keys for their directions. |

Both project servers install SMB 3.0 signing and cipher keys after authentication, independently of the negotiated dialect. At SMB 3.1.1 they accumulate a SHA-512 transcript starting at the digest of the empty string, and their key derivation does not consume it. The audit used a zero-filled 64-byte starting value and hashed the two NEGOTIATE messages, the first SESSION_SETUP request and challenge, and the final SESSION_SETUP request. The resulting key verified the Samba final response and the available SMB 3.1.1 tree signatures or transforms. In the encryption-required cases, the Go client's TREE_CONNECT matched the SMB 3.1.1 cipher key alone while both project servers opened transforms with the SMB 3.0 key. [Managed key selection](../../../src/Smb.Server/ServerCommands.cs#L190) · [MS-SMB2 negotiate hash](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3b29f3af-86f9-4962-8cf3-43471cb59363) · [MS-SMB2 session key and signature rules](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5ed93f06-a1d2-4837-8954-fa8b833c2654)

The managed client verifies the final SESSION_SETUP signature using the negotiated dialect before enabling the session. Pinned Go enables receive-side verification after consuming the final SESSION_SETUP response, so it first surfaces the server mismatch on the tree request. In the plaintext cases the client also rejects the denial's mismatched signature. The server's key selection is inherited and the managed client's earlier failure comes from its final-response verification. [Managed client setup](../../../src/Smb.Client/ClientConnection.cs#L92) · [Pinned Go client setup](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/session.go#L216) · [Pinned Go receive loop](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L523)

The optional audit used Python 3.12.3 with `cryptography` 41.0.7 and OpenSSL 3.0.13 with its legacy provider for the disposable fixture's NTLM credential. The JSON records negotiated fields and which calculations matched. The observer keeps the handshake frames and keys in memory for the fixture connection. [Audit implementation](handshake_audit.py)

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --matrix /tmp/smb-handshake-audit --verify --legacy-managed-baseline --handshake-audit --managed-revision 5a3f19b
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --legacy-managed-baseline --verify-capture /tmp/smb-handshake-audit/dialect-matrix.json
```

## Integrated client credit verification

At `23b57be9b7c35cf09bf58507ab0b08254e76868c`, the live and saved-capture verifiers passed all 98 cases. Every case matched the `36bc1f3` capture, including the completed stages, first error, byte count and SHA-256, wire summary, and empty share. All 36 Samba cases passed. Across the three hosts, 56 completed through LOGOFF, eight verified the bytes and cleaned up before the inherited LOGOFF failure, and 34 stopped during setup or tree connect. Reproduce with the matrix command above using `--managed-revision 23b57be` and a new output directory. [Previous integrated run](../../../docs/release-checklist.md#open-release-gates)

The pinned Go client suite gave 22 passes and 13 failures on each project disk host at SMB 3.0. All 35 named outcomes and diagnostics, 33 supplemental observations, and the suite and probe filesystem snapshots matched a fresh `36bc1f3` replay and the checked-in reference. [Upstream suite and reproduction](../README.md#pinned-go-smb2-suite-against-both-servers)

On Samba 4.22.10 with the upstream `tmp` and read-only `tmp2` shares, all 35 pinned Go tests passed at the default credit balance. At `23b57be` the managed `interop` run with `SMB_CLIENT_PROFILE=samba` used bounded output sizing and passed all five dialects with `SMB_CLIENT_MAX_CREDITS=128` and again with `SMB_CLIENT_MAX_CREDITS=1`. The writable share was empty after each run. [Managed file workflows](../ClientTests.cs)

## Integrated server READ and NEGOTIATE verification

The live matrix and saved-capture verifier at `90aa8c3` matched all 98 outcomes after the server began using backend short-read results and the wire parser began reusing caller-supplied negotiate context segments. All 36 Samba workflows passed. Across the matrix, 56 workflows completed through LOGOFF, eight verified file contents and cleanup before LOGOFF failed, 17 stopped at SESSION_SETUP, and 17 stopped at TREE_CONNECT (15 signature failures and two EOFs). To reproduce, use the matrix command above with `--managed-revision 90aa8c3` and a fresh output directory.

## Candidate verification at `bc01904`

The live and saved-capture verifiers passed at `bc019045ffb8463a14fbfa463bc6878396ba8a7d` on Linux x64. All 98 case records matched the saved `47257f2` baseline for completed stages, first error, readback, wire counts, and share residue. The complete handshake audit records also matched the 54-case `5a3f19b` capture, including the negotiation and token fields. All 64 workflows that reached READ verified the payload bytes, and every share ended empty.

| Host | Completed through LOGOFF | SESSION_SETUP rejection | Signed TREE_CONNECT denial | Encrypted TREE_CONNECT EOF | Signed LOGOFF rejection |
| --- | ---: | ---: | ---: | ---: | ---: |
| Pinned Go | 4 | 7 | 6 | 1 | 8 |
| Managed | 16 | 10 | 9 | 1 | 0 |
| Samba 4.22.10 | 36 | 0 | 0 | 0 | 0 |

Both project hosts used SMB 3.0 keys for SESSION_SETUP and TREE_CONNECT at SMB 2.0.2, 2.1, and 3.1.1. The managed client rejected 17 final SESSION_SETUP signatures before sending a tree request. The pinned client proceeded to TREE_CONNECT, where both servers denied the 15 correctly signed plaintext requests and closed both connections carrying an SMB 3.1.1 AES-128-CCM tree request. The managed host reported `AuthenticationTagMismatchException` on its encrypted connection. All 20 audited Samba handshakes verified with the negotiated keys and completed the workflow. [Handshake calculations](#session-setup-and-tree-connect-at-smb-202-21-and-311)

A focused replay of the 44 SMB 3.0 and 3.0.2 cases inspected the final LOGOFF exchange using keys independently derived from each fixture handshake. All 32 plaintext requests verified with AES-CMAC. The eight pinned Go replies had `STATUS_SUCCESS` and echoed the request signature, which failed reply verification in both clients. All 24 managed and Samba plaintext replies carried valid signatures. All 12 encrypted requests authenticated with the client-to-server AES-128-CCM key. The four pinned Go replies were unsigned plaintext success, which both clients accepted in the encryption profile. The eight managed and Samba replies authenticated with the server-to-client AES-128-CCM key.

The pinned Go handler removes the session before the reply path looks up the signing and encryption keys. Its plaintext reply retains the request's signed bit and signature. The managed host retains the retired session's keys through response encoding and then disposes of them. Both clients complete LOGOFF there. The managed probe also retains the baseline's additional QUERY_INFO for `FileStandardInformation` before READ, from the example's `Stream.CopyToAsync` length check. The Go example uses `io.ReadAll`. [Pinned LOGOFF dispatch](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/dispatch.go#L199-L208) · [Pinned response signing](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/server.go#L396-L418) · [Pinned response encryption](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/encryption_handlers.go#L30-L56) · [Managed response protection](../../../src/Smb.Server/ServerConnection.cs#L289) · [Managed example](ClientExample.cs.txt) · [Go example](client-example.go)

The first supplemental replay missed the final LOGOFF exchange in the Samba server-signing SMB 3.0 managed-client case. A full replay captured all 44 exchanges. In 30 further SMB 3.0 server-signing runs per client, both clients completed 29 workflows. The managed client rejected an unsigned `STATUS_PENDING` on READ and the pinned client rejected one on WRITE. Both returned `signing required` and left `hello.txt` in their disposable shares. The release history records the same Samba interim-reply issue on WRITE. [Earlier Samba result](../../../docs/release-checklist.md#open-release-gates)

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --matrix /tmp/smb-dialect-bc01904 --verify --legacy-managed-baseline --handshake-audit --managed-revision bc01904
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --legacy-managed-baseline --verify-capture /tmp/smb-dialect-bc01904/dialect-matrix.json
```

## Failed-dial ownership and file output sizing at `5932a74`

On 2026-11-26, the Linux x64 live matrix and offline capture verifier passed at `5932a74fe7ab4c6d5a6c3fc61ea55fa596c7d92c`, which includes the failed-dial receiver and negotiated file output sizing changes. The packaged client and host used .NET SDK `10.0.114` and runtime `10.0.14`, with the pinned Go peers and Samba `4.22.10-r0` described above. Direct comparisons with the saved `47257f2` and `3863626` captures matched all 98 identities, stages, first errors, readback counts and hashes, wire counts, and share contents. The full 54 handshake records also matched the saved `5a3f19b` and `3863626` captures, including the NTLMv2 proof, negotiated fields, and signing and encryption results.

All 36 Samba workflows completed through LOGOFF. Across the three hosts, 56 workflows completed through LOGOFF and eight verified the 12-byte payload and cleaned up before the pinned Go host's signed LOGOFF rejection. The 34 earlier stops reproduced 17 final SESSION_SETUP signature rejections, 15 signed TREE_CONNECT denials, and two encrypted TREE_CONNECT EOFs. All 98 shares ended empty.

For a second live run, the packaged example opened a `TcpClient` and passed its `NetworkStream` to `DialAsync` with `leaveOpen: true` in place of `ConnectAsync`. All 49 managed case records, including 27 handshake records, matched the owned-connection run. There were 28 complete workflows, four signed LOGOFF rejections after cleanup, and 17 final SESSION_SETUP signature rejections. All 49 shares ended empty. [Packaged example](ClientExample.cs.txt)

Both clients printed `Hello world!` and left empty shares in all four default-offer example pairings. Both completed LOGOFF on the managed host and reproduced the signed LOGOFF rejection on the pinned Go host. The Release client and consumer suites passed. The client suite exercised failed dial on connected sockets, owned streams, and caller-owned streams. It also verified caller access to the stream after successful LOGOFF. The scripted credit-window checks passed in both output sizing modes, and a caller-owned `NetworkStream` replay of the same checks matched the owned-socket results, including truncated QUERY_INFO and oversized READ reply rejection. [Ownership fixture](../DialTransportOwnershipTests.cs) · [Credit-window fixtures](../ResponseBufferTests.cs) · [Example mapping](../../../docs/go-smb2-internal-accounting.md#standalone-example-on-authenticated-loopback)

```sh
revision=5932a74fe7ab4c6d5a6c3fc61ea55fa596c7d92c
capture=$(mktemp -d)
runner=tests/Smb.Client.Tests/Reference/run-client-example.py
python3 "$runner" --matrix "$capture/matrix" --verify --legacy-managed-baseline --handshake-audit --managed-revision "$revision"
python3 "$runner" --legacy-managed-baseline --verify-capture "$capture/matrix/dialect-matrix.json"
python3 "$runner"
dotnet run --project tests/Smb.Client.Tests -c Release
dotnet run --project tests/Smb.Client.Consumer.Tests -c Release
```

The full capture SHA-256 was `5e2d78591c3b4299e3e527a0ffc4dff56bebc24be5d2269b6a8d1de2633d0715`. The caller-owned stream capture SHA-256 was `a7ae081baa0913bbf68cd61b5bdc4cd29ed5d9bf732c266907ad354809bd96c2`.

### Reproduce the caller-owned stream run

Add `--supplied-stream` to replay the packaged .NET client against the same three hosts, dialects and policies. The capture records `managed_transport` as `supplied-stream` and contains 49 managed cases. The default capture records `owned` and contains 98 cases, including the 49 pinned Go client controls.

```sh
revision=5932a74fe7ab4c6d5a6c3fc61ea55fa596c7d92c
capture=$(mktemp -d)
runner=tests/Smb.Client.Tests/Reference/run-client-example.py
python3 "$runner" --matrix "$capture/owned" --verify --legacy-managed-baseline --handshake-audit --managed-revision "$revision"
python3 "$runner" --matrix "$capture/supplied" --verify --legacy-managed-baseline --handshake-audit --managed-revision "$revision" --supplied-stream
python3 "$runner" --legacy-managed-baseline --verify-capture "$capture/owned/dialect-matrix.json"
python3 "$runner" --legacy-managed-baseline --verify-capture "$capture/supplied/dialect-matrix.json"
```

With `jq`, compare the full managed records, including the handshake audit. Sorting the wire counters makes the comparison independent of the order in which the proxy recorded them.

```sh
managed_cases='[.cases[] | select(.client == "managed") | .wire |= sort] | sort_by(.host, .dialect, .policy)'
jq -S "$managed_cases" "$capture/owned/dialect-matrix.json" > "$capture/owned-managed.json"
jq -S "$managed_cases" "$capture/supplied/dialect-matrix.json" > "$capture/supplied-managed.json"
diff -u "$capture/owned-managed.json" "$capture/supplied-managed.json"
```

Both live and offline verifiers passed from a clean Linux x64 checkout on 2026-11-26. The diff found identical records for all 49 managed cases, including all fields in their 27 handshake audits. The 98 owned-run case records, including 54 audits, also matched the original `5932a74` capture.

SHA-256 digests from the clean-checkout replay

- Owned capture `45eb8e98c0774b738f60b8bf7176ad5051055106c23cc9a9b17dd9fa31544918`
- Supplied-stream capture `f4f9270b14eae107445a680874d20d803d897b119820c049366d63ebf7372727`
- Sorted managed records from either capture `5a13740da35c49c791fd5c44da6981bfbe71b9abab281b304aa478a7055d9e1f`

## Linux loopback release gate at `2c11a22`

On 2026-11-26, the live and offline verifiers passed at `2c11a221b604ea199198403868923cae3fb17bae` against the `47257f238280465c38d0018cb962e537bd5bebb5` baseline. The owned-connection run matched all 98 cases and 54 handshake audits. The caller-owned `NetworkStream` run used `DialAsync` with `leaveOpen: true` and matched all 49 managed client cases and 27 handshake audits. After sorting the wire counters, every case record in each run also matched the corresponding saved `5932a74fe7ab4c6d5a6c3fc61ea55fa596c7d92c` capture. This comparison included the completed stages, exact first error, byte count and hash, share contents, wire counts, and all recorded handshake fields.

| Connection | Server | Cases | Completed LOGOFF | SESSION_SETUP signature rejection | Signed TREE_CONNECT denial | Encrypted TREE_CONNECT EOF | Signed LOGOFF rejection |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Owned | Pinned Go | 26 | 4 | 7 | 6 | 1 | 8 |
| Owned | Managed | 36 | 16 | 10 | 9 | 1 | 0 |
| Owned | Samba | 36 | 36 | 0 | 0 | 0 | 0 |
| **Owned total** | | **98** | **56** | **17** | **15** | **2** | **8** |
| Caller-owned | Pinned Go | 13 | 2 | 7 | 0 | 0 | 4 |
| Caller-owned | Managed | 18 | 8 | 10 | 0 | 0 | 0 |
| Caller-owned | Samba | 18 | 18 | 0 | 0 | 0 | 0 |
| **Caller-owned total** | | **49** | **28** | **17** | **0** | **0** | **4** |

In the owned run, 81 cases completed client-side session setup. Of those, 64 mounted the share, wrote and read back all 12 bytes of `Hello world!`, closed and deleted `hello.txt`, and unmounted. In the caller-owned run, all 32 cases that completed session setup reached those same milestones. Every readback had SHA-256 `c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a`. The eight owned and four caller-owned LOGOFF rejections all came after file removal and unmount on the pinned Go server. All 98 owned and 49 caller-owned disposable shares were empty at the end of their cases.

Across the shared profiles, the Go client reached the same setup and tree-connect stages on the two project servers. Both clients reproduced the pinned server's signed LOGOFF rejection at SMB 3.0 and 3.0.2 under the ordinary and client-signing profiles, and both completed LOGOFF on the managed server in those cases. All 49 caller-owned stream records matched the managed client subset of the owned run, including the recorded handshake fields.

The runner used NTLMv2 over IPv4 loopback on Linux x86-64 (`6.8.0-138-generic`, ext4), with .NET SDK `10.0.114` and runtime `10.0.14`. It built the pinned client `82da9adcf15307deb147fbe4a0732d0e0b657e2c` with Go `1.22.2` and the pinned server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go `1.26.0`. Samba used packages `4.22.10-r0` on the pinned Alpine image with Podman `3.4.2`. Use the reproduction commands above with the full `2c11a22` revision. [Profiles and image pin](#settings-and-verification) · [Commands](#reproduce-the-caller-owned-stream-run)

SHA-256 digests of the saved captures

- Owned capture `c60e38f670b9aecf47ff7919be5e54c1ddcef4f48d692b8606b721733c4afc18`
- Caller-owned stream capture `0fe59166839aa77ec2180faf7d5d7737f44bf660043c422c17840b4a81a07d1b`

## Linux system timezone replay at `28917ed`

Both matrices ran with `TZ` and `TZDIR` unset and a private `/etc/localtime` linked to `Asia/Kolkata`. All 98 owned-connection records and 49 caller-owned stream records matched the preceding `2c11a22` run, including all 54 and 27 handshake audits. The owned run verified 64 payloads and completed 56 logoffs. The caller-owned run verified 32 payloads and completed 28 logoffs. All 147 shares ended empty. Offline verification in a separate network namespace reproduced the same outcomes.

The owned capture had SHA-256 `f061d42d0d74690c16f4426a852f54a24ba69b909ebe74ba6c49b0322254942b`. The caller-owned capture had SHA-256 `9c43eaa4b85a694f05eb619c25b80cb9fcd95141eb5a42100181ddbdc392a033`.

## Linux replay at `c9b3706`

The live and offline verifiers matched all 98 owned-connection cases and all 49 caller-owned stream cases, including 54 and 27 handshake audits respectively. The case records agreed with both `28917ed` and `2c11a22`. All 96 workflows that reached file I/O verified the 12-byte payload, closed and deleted the file, and unmounted. Of those, 84 completed LOGOFF and 12 reproduced the pinned Go server's LOGOFF rejection. Every disposable share ended empty.

| Connection ownership | Verified readbacks | Completed LOGOFF | Capture SHA-256 |
| --- | ---: | ---: | --- |
| Owned | 64 | 56 | `7638817d647eb48866428bf090a68278b09e2cb0aea7f906216bf52a580df148` |
| Caller-owned | 32 | 28 | `50483c2480b1b483e344c8d1b995b50bdaf71a3d746baba31f9a21e13254c3bf` |

## Linux replay at `b30b43a`

On 2026-11-26, both live and offline verifiers passed at `b30b43ad481961f201b9caa3db4833b61a9e8364` using the standard authenticated IPv4 loopback profiles. Both captures matched the saved `47257f2` workflow records and the full `5a3f19b` handshake records, including negotiated fields, signatures and encryption checks. All case records also matched the `c9b3706` replay. The 49 caller-owned `NetworkStream` records matched the managed subset of the owned run, including all 27 handshake audits. The matrix found no new managed regressions. [Reproduction commands](#reproduce-the-caller-owned-stream-run)

| Outcome | Owned connection | Caller-owned stream |
| --- | ---: | ---: |
| Cases with successful wire NEGOTIATE and final SESSION_SETUP replies | 98 | 49 |
| Detailed handshake audits | 54 | 27 |
| Client accepted SESSION_SETUP | 81 | 32 |
| Mounted, created, wrote, sought, verified readback, closed, deleted and unmounted | 64 | 32 |
| Completed LOGOFF | 56 | 28 |
| Final SESSION_SETUP signature rejection | 17 | 17 |
| Signed TREE_CONNECT denial | 15 | 0 |
| Encrypted TREE_CONNECT EOF | 2 | 0 |
| Pinned Go server LOGOFF signature rejection after cleanup | 8 | 4 |
| Empty shares at the end of the case | 98 | 49 |

Every completed readback matched the 12-byte `Hello world!` payload with SHA-256 `c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a`. Samba 4.22.10 completed all 36 owned and 18 caller-owned workflows through LOGOFF.

Capture SHA-256 digests

- Owned connection `33f361694a58aaf6a48decac3d8f4b0a6d14a92c3b332a5d5915e5e90e512f9f`
- Caller-owned stream `73afef536e286a0056e2649e2a1c44af80373280152493c874d54b9d17400246`

## Linux replay at `4d4d20f`

On 2026-11-26, the standard authenticated IPv4 loopback matrix passed live and offline verification at `4d4d20f55cb7610c8952f93e3abae23619e6db72`, which includes the READ and WRITE request preparation change in `5644fcd`. The workflow records matched the saved `47257f2` baseline, and the full handshake records matched the saved `5a3f19b` baseline. After sorting the wire counters, every case record matched its counterpart at `b30b43a`. The managed revision was the only capture metadata difference. All 49 caller-owned `NetworkStream` records matched the managed subset of the owned run. [Reproduction commands](#reproduce-the-caller-owned-stream-run)

| Outcome | Owned connections | Caller-owned streams |
| --- | ---: | ---: |
| Cases with successful wire NEGOTIATE and final SESSION_SETUP replies | 98 | 49 |
| Detailed handshake audits | 54 | 27 |
| Client accepted SESSION_SETUP | 81 | 32 |
| Exact readbacks with file closed, deleted and share unmounted | 64 | 32 |
| Completed LOGOFF | 56 | 28 |
| Final SESSION_SETUP signature rejection | 17 | 17 |
| Signed TREE_CONNECT denial | 15 | 0 |
| Encrypted TREE_CONNECT EOF | 2 | 0 |
| Pinned Go server LOGOFF signature rejection after cleanup | 8 | 4 |
| Empty disposable shares | 98 | 49 |

Each readback matched the 12 bytes of `Hello world!` with SHA-256 `c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a`. Samba 4.22.10 completed all 36 owned and 18 caller-owned workflows through LOGOFF. Both runs removed their temporary fixture directories.

Capture SHA-256 digests

- Owned connection `514c08b86ebffb7e6e249d9a1236d427c35c2e4ad1d56638e9b114d1918ea90e`
- Caller-owned stream `56587398db05d96d1c7e8a439791a8488d96af039aefba1a86d00144db374cf9`

## Integrated Linux SMB verification at `1ce3bd3`

On 2026-11-26, a clean Git archive of `1ce3bd3d893a122b660e02c8b7b09aa329eed539` built in Release with zero warnings and errors. All nine SMB Release executables and the cryptography rerun with `DOTNET_EnableHWIntrinsic=0` exited zero on Linux x64 with kernel `6.8.0-138-generic`, ext4, .NET SDK 10.0.114, and runtime 10.0.14. The earlier fresh package verifier on the same source passed seven packages, three independent consumers, and both host layouts with all 22 license and notice files in each. [Release loop](../../../README.md#build-and-run) · [Packaging verifier](../../packaging/verify.py)

Both live and offline authenticated loopback verifiers passed with the pinned Go peers and Samba 4.22.10. A separate comparison against the saved `47257f2` capture matched all 98 owned-connection records and all 49 caller-owned stream records, including completed stages, first errors, readback counts and hashes, sorted wire counts, and share residue. The caller-owned records also matched the managed subset of the new owned run. [Matrix settings and verification](#settings-and-verification)

| Outcome | Owned connections | Caller-owned streams |
| --- | ---: | ---: |
| Exact readback, close, delete and unmount | 64 | 32 |
| Completed LOGOFF | 56 | 28 |
| Pinned Go server LOGOFF signature rejection after cleanup | 8 | 4 |
| Final SESSION_SETUP signature rejection | 17 | 17 |
| Signed TREE_CONNECT denial | 15 | 0 |
| Encrypted TREE_CONNECT EOF | 2 | 0 |
| Empty disposable shares | 98 | 49 |

The ordinary profile accounted for 18 exact readbacks in 30 owned cases and nine in 15 caller-owned cases. Of those, 14 and seven respectively completed LOGOFF. Every readback matched the 12-byte `Hello world!` payload. Samba completed all 36 owned and 18 caller-owned workflows through LOGOFF. Both runs removed their disposable fixture directories and Samba containers.

Capture SHA-256 digests

- Owned connection `dd875a4b1810063691f099a4d64a7649f08c5959f3dc124df4adce2f738aa189`
- Caller-owned stream `dc5f6658b319a62d7350d4fa727461f152bbf26e97dcaa83952ef44f23a5d886`

## Linux receive-loop EOF verification at `4e13adb`

On 2026-11-26, the live and offline Linux x64 verifiers passed at `4e13adb2a85521eac9de1abff70690f67c3f512e` with the pinned Go peers and Samba 4.22.10. All 98 owned and 49 caller-owned stream outcome records matched the saved `1ce3bd3` captures, including completed stages, exact first errors, readback counts and hashes, sorted wire counts, and share residue. The new captures passed 54 and 27 handshake audits respectively, and the caller-owned records matched the managed subset of the owned run, including all audit fields. The runs verified 64 and 32 readbacks and completed 56 and 28 logoffs respectively. All 147 disposable shares ended empty. [Reproduction commands](#reproduce-the-caller-owned-stream-run)

The two previously recorded disconnects reproduced at `mount` with `connection error: EOF` in the pinned Go client. Each project host closed the required-encryption SMB 3.1.1 connection after one encrypted TREE_CONNECT and before replying. The audit verified both requests with the SMB 3.1.1 AES-128-CCM key, and the managed host again logged `AuthenticationTagMismatchException`. The managed client stopped at `dial` on both hosts in both ownership modes when it rejected the final SESSION_SETUP signature. [Handshake analysis](#session-setup-and-tree-connect-at-smb-202-21-and-311)

The existing Release client and transport tests passed. The client file-read fixture checked exact reference identity of the `SmbTransportException.Cause` for EOF at the start of a header or payload and unexpected EOF after part of either. [File-read fixture](../FileIoResultTests.cs)

Capture SHA-256 digests

- Owned connection `6e3b8fc631e3fd59a44ff005599a3005f77a1686eb3d830d60052461668c82ee`
- Caller-owned stream `6b6f9d8f1b0020dd6db8b50327dce158b50ed8428f0322d523e305412f151f62`
