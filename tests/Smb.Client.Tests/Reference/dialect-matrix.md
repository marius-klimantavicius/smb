# Phase 3 authenticated file workflow by dialect

Of 98 runs, 56 completed through LOGOFF and eight more verified the file bytes and unmounted before LOGOFF failed. The remaining 34 stopped during session setup or tree connect. Samba completed all 36 of its runs.

## Results

Each cell lists the **pinned Go client / packaged .NET client**. Both clients offered exactly the listed dialect. Every server selected it and returned `STATUS_SUCCESS` (`0x00000000`) for NEGOTIATE. NTLMv2 session setup returned `STATUS_MORE_PROCESSING_REQUIRED` (`0xc0000016`) and then a signed `STATUS_SUCCESS` on all 98 connections.

| Dialect | Policy | Pinned Go server | Managed host | Samba 4.22.10 |
| --- | --- | --- | --- | --- |
| SMB 2.0.2 (`0x0202`) | Ordinary | Tree / Setup | Tree / Setup | Pass / Pass |
| SMB 2.0.2 | Client requires signing | Tree / Setup | Tree / Setup | Pass / Pass |
| SMB 2.0.2 | Server requires signing | — | Tree / Setup | Pass / Pass |
| SMB 2.0.2 | Server requires encryption | — | — | — |
| SMB 2.1 (`0x0210`) | Ordinary | Tree / Setup | Tree / Setup | Pass / Pass |
| SMB 2.1 | Client requires signing | Tree / Setup | Tree / Setup | Pass / Pass |
| SMB 2.1 | Server requires signing | — | Tree / Setup | Pass / Pass |
| SMB 2.1 | Server requires encryption | — | — | — |
| SMB 3.0 (`0x0300`) | Ordinary | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0 | Client requires signing | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0 | Server requires signing | — | Pass / Pass | Pass / Pass |
| SMB 3.0 | Server requires encryption | Pass / Pass | Pass / Pass | Pass / Pass |
| SMB 3.0.2 (`0x0302`) | Ordinary | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0.2 | Client requires signing | Logoff / Logoff | Pass / Pass | Pass / Pass |
| SMB 3.0.2 | Server requires signing | — | Pass / Pass | Pass / Pass |
| SMB 3.0.2 | Server requires encryption | Pass / Pass | Pass / Pass | Pass / Pass |
| SMB 3.1.1 (`0x0311`) | Ordinary | Tree / Setup | Tree / Setup | Pass / Pass |
| SMB 3.1.1 | Client requires signing | Tree / Setup | Tree / Setup | Pass / Pass |
| SMB 3.1.1 | Server requires signing | — | Tree / Setup | Pass / Pass |
| SMB 3.1.1 | Server requires encryption | EOF / Setup | EOF / Setup | Pass / Pass |

- **Pass** completes session setup, tree connect, create, write, seek to offset zero, read to EOF, close, delete, tree disconnect and logoff. The write count and exact readback both matched the 12 bytes of `Hello world!` (SHA-256 `c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a`). The runner checked the on-disk share after every connection and found all 98 empty. The two probes follow the upstream example's sequence and check its deferred cleanup calls explicitly. [Example mapping](../../../docs/go-smb2-internal-accounting.md#standalone-example-on-authenticated-loopback)
- **Logoff** completes every stage through the byte check, close, delete and tree disconnect. The pinned server returned a LOGOFF response with status `0x00000000` and the signed bit set. Both clients returned `invalid response error: unverified packet returned`.
- **Tree** completes client-side session setup. The Go client sends a signed TREE_CONNECT and receives a signed `STATUS_ACCESS_DENIED` (`0xc0000022`). The client returns `invalid response error: unverified packet returned`.
- **Setup** is the packaged client's rejection of the final signed SESSION_SETUP success with `invalid response error: unverified packet returned`. It sends no TREE_CONNECT.
- **EOF** completes client-side session setup. The Go client sends one encrypted TREE_CONNECT and receives no reply before `connection error: EOF`. The earlier pinned Go replay reached the same stage on both hosts. [SMB 3.1.1 encryption replay](../../performance/README.md#encryption-required-reads-and-writes)
- **—** marks an unexercised cell. SMB 2.0.2 and 2.1 precede SMB encryption. The pinned Go server has no server-side option to require signing. For any failed run, stages after the failure were unexercised.

Unencrypted file workflows returned signed `STATUS_SUCCESS` for CREATE, WRITE, CLOSE, deletion and TREE_DISCONNECT. READ returned success for the data and `STATUS_END_OF_FILE` (`0xc0000011`) at EOF. The seek is a client API result. In required-encryption runs, the final SESSION_SETUP flags were `0x0004` and the successful file exchanges used SMB transforms in both directions. The pinned Go server's successful encrypted runs ended with a plaintext, unsigned LOGOFF success. The managed host and Samba completed LOGOFF in the encrypted exchange.

## Settings and verification

Before each Samba policy run, the fixture waits for a successful SMB2 NEGOTIATE reply on its published TCP port. Podman can accept connections while the container is still installing Samba. The readiness exchange uses its own connection and is excluded from the 98 recorded cases.

All runs used Direct TCP over IPv4 loopback, NTLMv2 as the fixture user `WORKGROUP\alice`, and a fresh writable local-disk `share`. The Go and managed hosts used an SMB 3.1.1 ceiling. Samba allowed SMB2_02 through SMB3_11. Ordinary and encryption runs exchanged signing-enabled mode (`0x0001`). The client-signing runs set `RequireMessageSigning` and sent `0x0002`, and the server-signing runs used the client default and received `0x0003`. Only the required-encryption profile enabled session encryption on the servers. It used AES-128-CCM for every SMB 3 dialect, with cipher ID `0x0001` in all encrypted SMB 3.1.1 NEGOTIATE replies. Separate combined signing-and-encryption settings and other SMB 3.1.1 ciphers were outside this comparison.

- Go client `hirochachacha/go-smb2 v1.1.0` at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, built with Go 1.22.2. Go server `sonroyaalmerol/go-smb-server v0.2.1-0.20260715123731-d07dc723a292` at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, built with Go 1.26.0. The launcher uses the public server options for dialect and encryption. [Module ZIP hashes](../../../docs/upstream-baseline.md#source-integrity) · [Go launcher](dialect-server.go)
- Managed host and packages built in Release from `3c0b36b0bf2105ae26c4c6359777a25697a87b70`, .NET SDK 10.0.114 and runtime 10.0.14. The consumer restored `Smb.Client` and its four dependencies from a fresh local NuGet feed. A second run at `47257f2` reproduced the table and is the verification baseline.
- Samba `samba-server` and `samba-common-tools` at `4.22.10-r0` on `docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2`, with Podman 3.4.2. The harness ran on Linux x86-64 and ext4 with Python 3.12.3.

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --matrix /tmp/smb-dialect-matrix --verify --managed-revision 47257f2
```

The output directory must be new. A warm Go module cache can omit `Origin.Hash`. The runner checks the pinned ZIP SHA-256 in every run, builds from the verified ZIP, and checks the origin commit when Go reports one. [Source pins](../../../docs/upstream-baseline.md#source-integrity)

Verification requires all 98 case identities and compares completed stages, the first client error, readback byte count and SHA-256, on-disk share residue, and observed SMB exchanges. The clients check the write count before completing the `write` stage. In the JSON, a `dial` failure with a signed final SESSION_SETUP success identifies **Setup**, and a `mount` failure identifies **Tree** or **EOF** depending on the exchange and client error. Completed encrypted logoff is checked through the client result and encrypted transform counts. A mismatch exits nonzero and reports the affected cases and fields, with the capture and server logs available for review. [Runner and baseline](run-client-example.py)

Use `--verify-capture` to verify a saved capture offline.

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --verify-capture /tmp/smb-dialect-matrix/dialect-matrix.json
```

For an exploratory run, use `--matrix` on its own. `--managed-revision` defaults to `HEAD` and selects a committed revision. The recorder exits successfully when it collects all cases. Run `--verify-capture` on its JSON to review per-case differences from the baseline, including changes that fix inherited failures.

## Integrated client credit verification

At `23b57be9b7c35cf09bf58507ab0b08254e76868c`, the live and saved-capture verifiers passed all 98 cases. Every case matched the `36bc1f3` capture, including the completed stages, first error, byte count and SHA-256, wire summary, and empty share. All 36 Samba cases passed. Across the three hosts, 56 completed through LOGOFF, eight verified the bytes and cleaned up before the inherited LOGOFF failure, and 34 stopped during setup or tree connect. Reproduce with the matrix command above using `--managed-revision 23b57be` and a new output directory. [Previous integrated run](../../../docs/release-checklist.md#open-release-gates)

The pinned Go client suite gave 22 passes and 13 failures on each project disk host at SMB 3.0. All 35 named outcomes and diagnostics, 33 supplemental observations, and the suite and probe filesystem snapshots matched a fresh `36bc1f3` replay and the checked-in reference. [Upstream suite and reproduction](../README.md#pinned-go-smb2-suite-against-both-servers)

On Samba 4.22.10 with the upstream `tmp` and read-only `tmp2` shares, all 35 pinned Go tests passed at the default credit balance. The managed `interop` run with `SMB_CLIENT_PROFILE=samba` passed all five dialects with `SMB_CLIENT_MAX_CREDITS=128` and again with `SMB_CLIENT_MAX_CREDITS=1`. The writable share was empty after each run. [Managed file workflows](../Program.cs)

## Integrated server READ and NEGOTIATE verification

The live matrix and saved-capture verifier at `90aa8c3` matched all 98 outcomes after the server began using backend short-read results and the wire parser began reusing caller-supplied negotiate context segments. All 36 Samba workflows passed. Across the matrix, 56 workflows completed through LOGOFF, eight verified file contents and cleanup before LOGOFF failed, 17 stopped at SESSION_SETUP, and 17 stopped at TREE_CONNECT (15 signature failures and two EOFs). To reproduce, use the matrix command above with `--managed-revision 90aa8c3` and a fresh output directory.
