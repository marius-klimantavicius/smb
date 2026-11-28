# Standalone SMB client gates at `0cd490b`

On 2026-11-26, the live verifier and the offline saved-capture verifier matched all 98 cases in the `47257f238280465c38d0018cb962e537bd5bebb5` baseline. Both verifiers also passed all 54 handshake audits. All 36 Samba cases completed through LOGOFF. The expanded client workflows reproduced the recorded failures. [Matrix baseline and handshake results](../../../tests/Smb.Client.Tests/Reference/dialect-matrix.md)

| Component | Revision or version |
| --- | --- |
| Managed client and host | `0cd490bb47b7e583ce56349e00501523975775e9`, .NET SDK `10.0.114` and runtime `10.0.14` |
| Managed workflow comparison | `151cda444abda6c1d6c9f057146ff34ee5586d97`, built from a separate Git archive |
| Pinned Go client | `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, Go `1.22.2` for the example and scripted peer tests, Go `1.26.0` for the full suite |
| Pinned Go host | `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, Go `1.26.0` |
| Samba | `4.22.10-r0`, Alpine image `sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2`, Podman `3.4.2` |
| Linux and audit tools | x86-64, kernel `6.8.0-138-generic`, ext4, Python `3.12.3`, `cryptography` `41.0.7`, OpenSSL `3.0.13` |

## Authenticated matrix and packaged example

Of the 98 authenticated cases, 56 completed through LOGOFF and eight verified the file bytes, removed the file and disconnected the tree before both clients rejected the pinned Go host's LOGOFF signature. Seventeen managed client sessions stopped at the final SESSION_SETUP signature. Seventeen pinned Go sessions stopped at TREE_CONNECT, with 15 signature failures and two EOFs on the first encrypted SMB 3.1.1 request. All 98 shares were empty. The 54 handshake audits verified the NTLMv2 proof and matched the expected signing and encryption calculations. [Capture verifier](../../../tests/Smb.Client.Tests/Reference/run-client-example.py) · [Handshake audit](../../../tests/Smb.Client.Tests/Reference/handshake_audit.py)

Both example clients printed `Hello world!` and left empty shares on both project hosts with the default offer. Go and .NET completed LOGOFF on the C# host and reproduced the same signature error on the Go host. The .NET example built against `Smb.Client` and its four dependencies restored from a fresh local NuGet feed. That same package consumer completed all 18 of its Samba cases in the five-dialect matrix. [Example inputs and expected results](../../go-smb2-internal-accounting.md#standalone-example-on-authenticated-loopback)

## Five dialects and two credit limits

The expanded sweep ran the unmodified pinned Go suite and the existing managed `interop` program for each peer, dialect and client credit limit. Signing was optional and session encryption was off. Both project hosts used the public `multi-share` fixture with an SMB 3.1.1 ceiling. The Go launcher supplied the ceiling with `server.WithDialect(0x0311)`. Samba used its `tmp` writable and `tmp2` read-only exports. Each invocation used an empty disposable share and the synthetic `WORKGROUP\alice` account over IPv4 loopback. [Pinned suite setup](../../../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers) · [Managed profiles](../../../tests/Smb.Client.Tests/README.md#interoperability)

| Peer | Dialects | Pinned Go suite at 128 credits | Pinned Go suite at one credit | Managed workflow at both limits |
| --- | --- | --- | --- | --- |
| Go and C#, each | 2.0.2, 2.1, 3.1.1 | 13 internal tests passed per run. Root suite stopped at TREE_CONNECT. | Same | Stopped at final SESSION_SETUP |
| Go and C#, each | 3.0, 3.0.2 | 22 passed, 13 failed per run | Same | Passed all eight workflows across the two hosts |
| Samba | 2.0.2 | 35 passed | 35 passed | Passed both workflows |
| Samba | 2.1, 3.0, 3.0.2, 3.1.1 | 35 passed per run | 27 passed, eight failed per run | Passed all eight workflows |

The managed program passed 18 of 30 workflows and reproduced 12 SESSION_SETUP stops. All 30 outcomes and empty share checks matched the fresh `151cda4` replay. On successful project-host workflows it asserted the inherited handle metadata response error and the pinned Go LOGOFF error, where applicable. On Samba it completed the broader metadata, directory, reparse, and read-only share checks at both credit limits. [Managed workflow](../../../tests/Smb.Client.Tests/ClientTests.cs)

The standard SMB 3.0 suite runner independently matched all 35 named results and diagnostics, the 33 supplemental observations, and the suite and probe filesystem snapshots in the checked-in `5c411e39fc571bc8919e81a91905a2150ed05f30` reference on each project host. The 13 failures were 12 directory-create collisions and empty share enumeration. The expanded Go sweep had 650 passes and 136 failures across 30 invocations. In 12 project-host runs `TestMain` stopped before the 22 root-package tests, leaving 264 cases unrun. The four failing one-credit Samba runs reproduced the eight `STATUS_INVALID_PARAMETER` results already recorded at SMB 3.0 across directory and file information queries and GET_REPARSE_POINT. [Checked-in named results](../../../tests/Smb.Client.Tests/Reference/reference-suite.json) · [One-credit baseline](../../../tests/Smb.Client.Tests/README.md#peer-granted-credit-limits)

## Cancellation and credit checks

Both managed Release test programs passed. They cover one-credit READ cancellation with and without an interim grant, return of available credits, discarded late replies, cleanup of remote handles, and cancellation while waiting for credits or a final SESSION_SETUP response. Fourteen pinned Go scripted peer tests also passed, covering deadlines, copy cancellation, close, logoff, tree disconnect and credit accounting. [Managed response fixtures](../../../tests/Smb.Client.Tests/ResponseBufferTests.cs) · [Managed consumer fixtures](../../../tests/Smb.Client.Consumer.Tests/ClientConsumerTests.cs) · [Go credit fixtures](../../../tests/Smb.Client.Tests/Reference/dialer-reconfiguration_test.go)

## Reproduction

Run from a clean checkout of the tested revision. Use a fresh output directory and point `go_client` and `go_server` at Git repositories containing the pinned commits.

```sh
revision=0cd490bb47b7e583ce56349e00501523975775e9
capture=$(mktemp -d)
reference=tests/Smb.Client.Tests/Reference
python3 "$reference/run-client-example.py" \
    --matrix "$capture/matrix" --verify --handshake-audit --managed-revision "$revision"
python3 "$reference/run-client-example.py" --verify-capture "$capture/matrix/dialect-matrix.json"
python3 "$reference/run-go-reference-suite.py" \
    "$go_client" "$go_server" "$capture/go-suite" --managed-revision "$revision"
python3 "$reference/run-client-example.py"
dotnet run --project tests/Smb.Client.Tests -c Release
dotnet run --project tests/Smb.Client.Consumer.Tests -c Release
```

For the expanded sweep, set the pinned suite's `conn.dialect` to one of `514`, `528`, `768`, `770` and `785`, and set top-level `max_credit_balance` to `128` or `1`. Use `GOWORK=off GOTOOLCHAIN=go1.26.0 go test -count=1 -json -timeout=60s ./...` in the archived client source. For each matching managed run set `SMB_CLIENT_DIALECTS` to the corresponding single dialect, `SMB_CLIENT_MAX_CREDITS` to the matching limit, and `SMB_CLIENT_PROFILE` to `pinned-go`, `pinned-csharp` or `samba`. Set `SMB_CLIENT_READONLY_SHARE=tmp2` for the Samba run. [Suite configuration](../../../tests/Smb.Client.Tests/Reference/reference-suite.json) · [Managed environment variables](../../../tests/Smb.Client.Tests/README.md#interoperability)

The SHA-256 of the saved matrix JSON was `51d0a4867bf108dae5c7521613da869cb202237639afaf3a3c38165c06285773`. The standard Go suite JSON was `f659187e934a532d28e9e3144e758e743b3d184d2550aa0278ef2896a87a8df1`.
