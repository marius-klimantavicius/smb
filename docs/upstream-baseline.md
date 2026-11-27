# Upstream parity evidence

The reference runs below used Linux x86-64 and Go 1.26.0. Counts are named test results from `go test -count=1 -json ./...`. Packages with no test files do not contribute to the counts.

| Reference working directory | Git revision | Passed | Skipped | Conditions |
| --- | --- | ---: | ---: | --- |
| go-smb-server, repository root | `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` | 38 | 0 | Default suite with local connections |
| go-smb2, repository root | `82da9adcf15307deb147fbe4a0732d0e0b657e2c` | 21 | 14 | Offline, no client_conf.json |
| go-smb2, repository root | Same | 35 | 0 | Samba 4.22.10, dialect 3.0, upstream test user and two shares |
| gokrb5, **v8/** inside the repository | `47cd2e7744531465a983bf457bac38e6ad8f4684` | 186 | 39 | `INTEGRATION=0 TESTAD=0 TESTPRIVILEGED=0`. Live KDC, AD, and privileged fixtures are separate gates. |

Enabling the Go server's integration build tag and race detector yielded 40 passing tests and no race reports with `go test -race -count=1 -tags integration ./...`.

## Source integrity

These SHA-256 digests identify the ZIP bytes downloaded from the Go module proxy. Check `go mod download -json module@version` for the path of the local ZIP and the Go module content hash. License and attribution texts are in the repository's `notices` directory.

| Module | Version | SHA-256 of module ZIP |
| --- | --- | --- |
| github.com/sonroyaalmerol/go-smb-server | v0.2.1-0.20260715123731-d07dc723a292 | fd3844ffb7b65c92490017a23fb6aa6cafe4f1fd3e83e22ce5c2ab6af208bbf0 |
| github.com/hirochachacha/go-smb2 | v1.1.0 | ba6e7a391cc5dfea104dae7b3730c6333671f230853d5e0778972b9de1511f0b |
| github.com/jcmturner/gokrb5/v8 | v8.4.4 | 8e468a1161302cb12b6e3f16bf31cd3b093f57c14325e11b348df1472860e313 |

## Samba fixture and observations

The isolated Podman fixture used `docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2`, with Alpine packages `samba-server`, `samba-client`, and `samba-common-tools` at `4.22.10-r0`. Samba exposed two shares of one disposable directory owned by the fixture user. The first share, `tmp`, was writable and `tmp2` was read-only. The Go client used upstream's `.github/client_conf.json` with the transport endpoint replaced by the container's published loopback port.

For the reverse direction, the container ran the pinned Go `examples/localdisk` on its loopback interface with a fresh Linux directory exported as `example`. The Samba client authenticated as the upstream example's WORKGROUP guest. Check the returned data, the per-operation SMB status, and the resulting filesystem. A successful process exit can accompany failed SMB operations.

| Operation | Observed on the Go server |
| --- | --- |
| Put, get, list and delete a root-level file | The listed size was 33 bytes. The retrieved file matched byte for byte and the backend file was removed. |
| Create a fresh directory | Samba printed `NT_STATUS_OBJECT_NAME_COLLISION`. The directory existed afterward. |
| Write and read a file in a subdirectory | Upload and download returned the correct contents. The backend created a filename containing a literal backslash. Samba's wildcard listing returned `NT_STATUS_NO_SUCH_FILE`. |
| Enumerate shares with `smbclient -L` | Samba printed a table header and zero share names, including when the disk share was directly accessible. |

These observations apply to the pinned Go implementation on Linux. Each C# parity result needs its own recorded run.

### Local directory search patterns

The pinned server's `LocalBackend.Open` and `Handle.Enumerate` produced the results below on Linux with Go 1.26.0. Each run used a fresh temporary directory containing only the indicated entry. During a wildcard retry, Go's `filepath.Match` advances through the UTF-8 name one byte at a time. A subsequent `?` or character class can therefore match a continuation byte as the Unicode replacement character.

| Search pattern | Directory entry | Enumeration result |
| --- | --- | --- |
| `*??` | `日` | Returned `日` |
| `*[�]` | `é` | Returned `é` |
| `z*[` | `a` | Empty result |
| `z*[` | `z` | Returned a bad-search-pattern error |
| `[` | Empty directory | Empty result |

The managed matcher agreed with Go on all 11,466 additional Linux comparisons. The run combined every one-, two- and three-token pattern made from `a`, `é`, `日`, `🌲`, `*`, `?`, `[a-é]`, `[^日]` and `[�]` with 14 names. The checked-in fixture also covers malformed patterns and OS-specific separators. [Matcher fixtures](../tests/Smb.Server.Vfs.Tests/Reference/file-pattern.json)

### Directory listing ends after one successful server response

On a Linux disk share containing 3,100 files with 400-byte directory records, both go-smb2 and the standalone .NET client listed only the first 163 files against pinned Go and managed `f2ff3c5`. Both servers returned `STATUS_NO_MORE_FILES` on the second query. Samba returned all 3,100 entries to both clients across two successful responses per listing. The managed paging fix returned all 3,100 across 20 successful responses per listing. Whole-directory reads and 113-entry reads agreed on membership and metadata. [Reproduction and results](../tests/Smb.Client.Tests/README.md#large-directory-enumeration)

### Modification times supplied to a backend

The Go server's basic-information handler uses `wire.FiletimeToTime` for nonzero fields. Its unsigned subtraction wraps for dates before 1970. A custom backend receives that full timestamp. The Go disk backend passes it to `os.Chtimes`, which converts through signed 64-bit Unix nanoseconds. The table records both values from the pinned Go wire and disk packages on the Linux test host. Filesystem timestamp ranges and precision can vary.

| Wire FILETIME | Unix seconds and nanoseconds passed to the VFS | Modification time read back from disk |
| ---: | --- | --- |
| 1 | 1833029933770 s + 955161700 ns | 2185-07-21T23:34:33.709551716Z |
| 94354848000000000 (1900-01-01) | 1842465418570 s + 955161600 ns | 1901-12-13T20:45:52Z |
| 116444735999999999 | 1844674407370 s + 955161500 ns | 1969-12-31T23:59:59.9999999Z |
| 116444736000000000 | 0 s + 0 ns | 1970-01-01T00:00:00Z |
| 126543168000000000 | 1009843200 s + 0 ns | 2002-01-01T00:00:00Z |
| 18446744073709551615 | 1833029933770 s + 955161500 ns | 2185-07-21T23:34:33.709551516Z |

## C# interoperability checks

The C# server passed the pinned Go client's `TestIntegration_ReferenceClient` and `TestIntegration_Encrypted` with the test endpoint directed to the C# host. The pinned server's Kerberos client fixtures also passed `TestKerberosE2E_SessionSetupAndSigning` and `TestKerberosE2E_RejectsBadToken` against the C# keytab host. The managed NTLM initiator completed SMB 3.0.2 authentication against Samba 4.22.10 and verified the signature on SESSION_SETUP with the derived key.

With Samba 4.22.10 as the client, the Go and C# NTLM hosts both passed byte-for-byte put/get at the share root and in a subdirectory on Linux. Both returned the directory-create collision with the same on-disk side effect, failed the nested wildcard listing, and returned an empty share enumeration. The Samba command exit code for the nested listing was 1 on both.

The full standalone go-smb2 suite also matched across both hosts, with 22 passes, 13 failures, zero skips, and identical Linux filesystem results. A separate probe reached operations after the suite's shared directory-create failure and recorded matching results for both hosts. [Runner and findings](../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers) · [Named JSON results](../tests/Smb.Client.Tests/Reference/reference-suite.json)

### Integrated release verification at `4a81f54`

All nine Release test programs passed on Linux x64 and on native Windows Server 2022 and 2025. The seven library packages restored from an isolated feed and passed their package checks. Independent consumers ran against `Smb.Client`, `Smb.Server` and `Kerberos`. The live MIT KDC accepted password and keytab exchanges for all six configured encryption profiles. [Package verifier](../tests/packaging/verify.py) · [Kerberos message comparisons](../tests/Kerberos.Tests/Reference/messages-api.md#deterministic-comparisons)

The full pinned go-smb2 comparison reproduced all 35 named outcomes on both disk servers (22 passes, 13 failures), all 33 supplemental operation observations and the resulting files. The pinned Go server replay also passed, including create, readback, delete and lock cases on empty in-memory shares. The 32 managed wire vectors include the optimized filename conversion path. [Client comparison](../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers) · [Server case inventory](../tests/Smb.Server.Tests/Reference/upstream-tests.md) · [Filename timings and allocations](../tests/performance/README.md#filename-conversion)

The local evidence is under `artifacts/verification/`. The Linux files are `linux/4a81f54-release.log`, `linux/4a81f54-kdc.log` and `linux/4a81f54-go-interop.log`. The native suite logs are `windows-2022/4a81f54-offline.log` and `windows-2025/4a81f54-offline.log`.

### Integrated release verification at `d976f3a`

All nine managed Release suites passed on Linux x64, Windows Server 2022 build 20348.587, and Windows Server 2025 build 26100.32230. Both guests ran in disposable overlays. Package validation built seven libraries and ran independent Kerberos, SMB client, and SMB server consumers. All twelve password and keytab cases passed against the live MIT KDC, including service validation. The standalone TGS reply verifier matched the pinned Go outcomes in 18 cases with a named request principal. A nineteenth fixture confirmed that Go rejects an omitted principal. The managed API lets a caller supply the already authenticated client in this case and requires it to match the reply. [Package verifier](../tests/packaging/verify.py) · [TGS verification fixtures](../tests/Kerberos.Tests/Reference/tgs-reply-verify.txt)

The go-smb2 suite produced the same 22 passes and 13 inherited failures on the Go and C# servers. The 33 additional observations and disk snapshots matched the checked-in report. At `53c7fd9` the pinned Go server replay passed, and at `b4fcf83` the managed client passed the normal and signing-required Samba profiles for all five SMB dialects. The public wire and transport consumer resolves all 345 pinned declarations and members. All 34 wire vectors passed on each tested OS. [Go client suite](../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers) · [Wire and transport consumer](wire-transport-api/README.md)

The local logs under `artifacts/verification/` use the revision and test name. The two Windows logs are `windows-2022/d976f3a-offline.log` and `windows-2025/d976f3a-offline.log`. Linux stores the release and KDC logs, the Go client JSON report, the pinned server replay and the Samba runs in `linux/`.

### Integrated release verification at `30be1c6`

All nine Release suites passed on Linux x64 and in Windows Server 2022 and 2025 overlays at both `a9f0f27` and `30be1c6`. Both revisions passed the seven-package verifier and its three independent consumers. At `30be1c6`, six encryption profiles each passed live AS exchange, offline verification of the resulting AS reply, TGS exchange, and service validation with both password and keytab credentials. The pinned SMB server replay passed at the same revision. The local KDC log is `artifacts/verification/linux/7f8a705-kdc.log`, named for the Git tree of `30be1c6`. [AS reply verification](../tests/Kerberos.Tests/Reference/messages-api.md) · [Package verifier](../tests/packaging/verify.py)

The encryption-required SMB benchmark at `a9f0f27` confirmed AES-128-CCM transforms and plaintext readback on both servers in all 20 SMB 3.0.2 wire probes. For SMB 3.1.1 the pinned go-smb2 client completed session setup with each server, then received EOF on its first encrypted tree connect. The timing report covers the working 3.0.2 dialect. [Paired results and commands](../tests/performance/README.md#encryption-required-reads-and-writes)

### Integrated release verification at `06e0b88`

All nine Release suites passed on Linux x64, Windows Server 2022 build 20348.587 and Windows Server 2025 build 26100.32230. Seven packages passed dependency and contents checks, and three independent applications consumed the packed client, server and Kerberos libraries. The live MIT KDC passed password and keytab authentication for all six encryption profiles, including offline AS reply verification, service ticket acquisition and service acceptance. The new Go comparisons matched all 18 ticket lifetime cases and all 32 password-salt cases. [Ticket lifetime fixtures](../tests/Kerberos.Tests/Reference/ticket-validity.txt) · [Salt fixtures](../tests/Kerberos.Tests/Reference/as-exchange-salts.txt)

The pinned go-smb2 suite reproduced the 22 passes and 13 failures on each server, all 33 supplemental observations and the resulting disk contents. The pinned Go server replay passed. Against Samba 4.22.10, the standalone managed client passed the file and required-signing workflows at all five dialects from SMB 2.0.2 through 3.1.1. The public wire and transport probe checked 345 API entries and regenerated all 34 wire vectors. [Client replay](../tests/Smb.Client.Tests/Reference/run-go-reference-suite.py) · [Server replay](../tests/Smb.Server.Tests/compare-pinned-go.sh) · [Wire inventory](wire-transport-api/README.md)

### Kerberos password-change replies and transited realms

At `4618261`, all nine Release suites passed on Linux x64 and Windows Server 2022 and 2025. The twelve password-change reply fixtures regenerated byte-for-byte from gokrb5 v8.4.4. The two peers in the SMB lifecycle comparison also drained every additional socket and share descriptor in all four measured rounds at that managed revision. [Password-change fixtures](../tests/Kerberos.Tests/Reference/kpasswd-replies.txt) · [Lifecycle workload](../tests/performance/README.md#paired-lifecycle-comparison)

At `7d2ed7e`, the standalone transited-realm codec matched four Go DER fixtures. All nine Linux Release suites, seven packages and three independent package consumers passed. The live MIT KDC matrix passed all twelve password and keytab cases through AS exchange, offline AS verification, TGS exchange and service acceptance. [Transited-realm fixtures](../tests/Kerberos.Tests/Reference/transited-encoding.txt)

### Windows native client

Each guest used a fresh qcow2 overlay of the Windows image in the VM runbook. Its native client connected over a private QEMU network with TCP 445 forwarded to each server. The NTLM fixture used the same WORKGROUP user, password, share name, and server defaults on the Go and C# hosts. The Samba control used its own writable share and user. The Windows SMB policies were the guest defaults. Both guests identified their installation type as Server Core and had no explorer.exe. The native checks used the Windows SMB client from PowerShell.

| Native Windows client | Client requires signing | Go server | C# server | Samba control |
| --- | --- | --- | --- | --- |
| Server 2022 Datacenter Evaluation, build 20348 | No | System error 121, semaphore timeout | System error 121, semaphore timeout | Connected, listed the share, and read the fixture |
| Server 2025 Standard Evaluation, build 26100 | Yes | System error 64, network name unavailable | System error 64, network name unavailable | Connected with signed SMB 3.1.1, listed the share, and read the fixture |

Matching Windows error codes establish the result of this access attempt. Successful native Windows file serving remains unverified.

The retest at C# `4618261` and Go `d07dc723` reproduced those errors on both guests. Neither server answered the first multi-protocol negotiation. After a successful signed Samba mapping at each test address, the native clients reached direct SMB2 negotiation with Go at SMB 2.1 and C# at SMB 3.0.2, then disconnected before session setup. Both signed Samba controls passed byte-verified I/O and cleanup. [Windows native client retest](interop/windows-native.md)

The Release C# transport tests, 30 Go-generated wire vectors, signing and encryption fixtures, NTLMv2 and SPNEGO fixtures, and initial Kerberos reference checks passed on both Windows builds. VFS checks covered metadata, rename, directory handle lifetime, copying, and IPC. The first VFS retest skipped Windows link creation. Each result applies to the tested component revision.

The subsequent VFS run attempted Windows link creation on both guests. Later checks on Linux and both guests opened an administrator-created relative link within the share and verified its listing metadata. Through SMB on Linux, the pinned Go client read identical target bytes via such a link from both the Go and C# hosts. Both passed the link policy, directory-handle lifetime, same-file copy, and SRVSVC tests. Six server test groups also passed on both guests, covering session isolation and signing, compound and file operations, locks and oplocks, change notifications, IPC and FSCTLs, and handle cleanup.

### KDC and server tests

At `dc9d864`, both password and client-keytab authentication passed against a fresh Samba AD domain. A separate client verified each AS reply offline. The service accepted the SPNEGO token and verified its PAC, and MIT independently verified the service ticket with its keytab. [Environment and reproduced exchanges](interop/samba-ad.md)

The standalone C# Kerberos client acquired TGTs and service tickets from an MIT KDC and a Samba AD domain controller in separate disposable Podman containers. The C# keytab acceptor validated tokens both with and without an initiator subkey. Replay rejection passed. The AD service ticket used RC4 with an AES-256 session key. The PAC signature and three group SIDs were verified, including the domain users SID. Reproduce with the environment-controlled live checks in `tests/Kerberos.Tests`; provision separate fixture credentials and a matching service keytab.

The MIT fixture also exercised a client keytab, an MIT-issued credential cache, and changing a disposable account's password and restoring it. Using the upstream TEST.GOKRB5 and RESDOM.GOKRB5 KDC images, the managed client followed a referral into the resource realm. Its service accepted the resulting ticket with its own keytab. The Go comparison passed with `noaddresses = true` and TCP on the same translated container network.

The upstream KDC image tagged `kdc-latest` issued service tickets with session keys using DES3, RC4-HMAC, AES-128/256 with SHA-1 and AES-128/256 with SHA-2. The managed six-profile suite ran on Linux, Windows Server 2022 and Windows Server 2025. On each OS, all twelve combinations of password or keytab and profile completed AS exchange, TGS exchange, and service-side keytab verification. The Windows guests reached the same disposable KDC through private TCP forwarding. The subsequent public AS/TGS and GSS/SPNEGO API tests also passed for all twelve combinations on each OS. All three reproduced the pinned client’s service-ticket renewal rejection.

To reproduce the six-profile matrix from the repository root, set `gokrb5_v8` to the absolute path of the pinned Go checkout's `v8` directory. The container uses the public `TEST.GOKRB5` fixture principals. The service fixture belongs to `HTTP/host.test.gokrb5`.

```sh
(
  set -eu
  : "${gokrb5_v8:?set this to the pinned gokrb5 v8 directory}"
  work=$(mktemp -d)
  cid=
  trap 'if [ -n "$cid" ]; then podman rm -f "$cid" >/dev/null; fi; rm -rf "$work"' EXIT
  xxd -r -p tests/Kerberos.Tests/Reference/service-keytab.hex > "$work/service.keytab"
  cid=$(podman run -d -p 127.0.0.1::88/tcp \
    docker.io/jcmturner/gokrb5@sha256:0df1171d24e0bf4ac6add6ca6f4a604f69e5d8c0891f01e158d7ad870cde95a7)
  KERBEROS_TEST_PROFILE_KDC=$(podman port "$cid" 88/tcp) \
  KERBEROS_TEST_PROFILE_REALM=TEST.GOKRB5 \
  KERBEROS_TEST_PROFILE_USERNAME=testuser1 \
  KERBEROS_TEST_PROFILE_PASSWORD=passwordvalue \
  KERBEROS_TEST_PROFILE_CLIENT_KEYTAB="$gokrb5_v8/test/testdata/testuser1.testtab" \
  KERBEROS_TEST_PROFILE_SERVICE_KEYTAB="$work/service.keytab" \
  KERBEROS_TEST_PROFILE_SERVICE=HTTP/host.test.gokrb5 \
    dotnet run --project tests/Kerberos.Tests -c Release
)
```

The managed HTTP client and service completed SPNEGO with the MIT and Samba AD fixtures. Go's Gorilla session store decoded managed cookies from each realm. Managed tests also consumed signed and encrypted cookies generated by Go. The runnable HTTP example preserved its session ID across a second request. As a separate implementation check, the .NET client requested the protected mod_auth_gssapi page in the upstream Apache container twice. Both requests returned HTTP 200 with the expected realm.

The six pinned Go `TestEndToEnd_*` cases also passed against the C# server, including locking, notifications and delete-on-close. Run `tests/Smb.Server.Tests/compare-pinned-go.sh /path/to/go-smb-server` to run these six cases and the four integration and Kerberos cases against the managed host.

A separate Samba CLI attempt used a real AD-issued CIFS ticket. Both the Go and C# hosts returned the same client-visible `NT_STATUS_INTERNAL_ERROR` during GSS session setup. The standalone ticket verification and signed Go-client SMB exchange above passed independently.

### Standalone SMB client against Windows servers

Linux .NET 10 connected to the native file service of each disposable Windows guest with a local fixture account, a writable share and a read-only share. The C# client file workflow passed separately at SMB 2.0.2, 2.1, 3.0, 3.0.2, and 3.1.1 on both guests. A third share required encryption. Full transfers passed with AES-128-CCM for SMB 3.0 and 3.0.2, and AES-128-GCM for SMB 3.1.1. The native servers retained their default signing settings.

The self-contained .NET client also ran inside both Windows guests. Each guest passed the same five dialect workflows and three encryption-required transfer workflows against its native SMB service.

The whole-file read changes in `557f433` passed all eight transfer workflows again on both native servers, including a byte comparison after downloading the uploaded file. The same client assemblies passed the offline tests for ten Go-derived READ transcripts. On fresh overlays of builds 20348.587 and 26100.32230, the Kerberos configuration and host-address tests and all server directory-pattern tests passed. The server tests also exercised timestamp updates through Direct TCP and the VFS. The seven Go SET_INFO cases gave identical Windows results on both guests, including the stored 1900 date and the negative sub-tick rounding case. [Windows timestamp vectors](../tests/Smb.Server.Tests/Reference/set-info-timestamps-windows.txt)

All nine Release test executables passed at both `12b366e` and `a22ec9e` on Linux x64, Windows Server 2022 build 20348.587 and Windows Server 2025 build 26100.32230. For each revision, both Windows guests used self-contained win-x64 binaries built from its Git archive with .NET SDK 10.0.114. Each guest booted from a private overlay and read the binaries and fixtures from a read-only test disc. These runs cover the client timestamp and failed-write position fixtures and the standalone Kerberos identity and keytab metadata fixtures. The second revision also exercised nanosecond identity round trips, negative client read and write positions, and the different directory metadata returned by Linux and Windows during file changes. The Linux package check also restored from an empty local feed and consumed the freshly built Kerberos, client and server packages from three separate applications.

In the reverse reference test, the pinned Go client passed 34 tests on each Windows server. One test skipped its symbolic-link branch when the fixture user could not create a remote reparse point. The test hardcodes the names `tmp` and `tmp2` for share enumeration. The fixture exported those names in addition to the configurable writable and read-only names.

### Fixture identifiers and logs

The official gokrb5 fixtures below are the Linux/amd64 images used for the profile, referral, timer and HTTP checks. The loopback fixture configuration selected TCP and set `noaddresses = true` to account for address translation. Published ports and disposable user credentials are supplied to the runners through environment variables. The Windows excerpts retain the OS build, status, dialect, cipher and KDC profile results. [Windows verification output](interop/windows.txt)

| Image tag under `docker.io/jcmturner/gokrb5` | Manifest digest |
| --- | --- |
| `kdc-centos-default` | `sha256:efffbbc8f0a4255b63df7ce38dcdaceda25944108ff617a1d8386529fefba6df` |
| `kdc-older` | `sha256:470174918c627caa279c2e2b3baadaf1a7c9ba4ec61e71c74d60b2136b72cc45` |
| `kdc-latest` | `sha256:0df1171d24e0bf4ac6add6ca6f4a604f69e5d8c0891f01e158d7ad870cde95a7` |
| `kdc-resdom` | `sha256:31bd0837cf3a77ab1d3ede7548d6cd168a5afbee7a6a01f970cd4a841d42cefa` |
| `kdc-shorttickets` | `sha256:caafd05390d6e52ba1ef88580b124f3073e6d332037d75dcd67ffd7f4d5b817e` |
| `http` | `sha256:372dfb026206560ac7be571e2b1b176eb2acc7996267024a22a7977a089d0a4e` |

The pinned Go client and SPNEGO packages passed 21 selected KDC tests across these fixtures. They cover password and keytab login, six encryption types, failed login, next-KDC retry, invalid SPNs, cross-realm referrals, service acceptance, file upload, and client teardown. An additional run passed multi-threaded HTTP client use, and the short-ticket test passed its two-minute renewal loop. The two Go tests requiring a privileged native credential cache skipped in this run. The managed cache workflow used an MIT-issued FILE cache.

### Kerberos host-address helpers

On Linux, gokrb5 v8.4.4 `types.GetHostAddress` splits the host and port, parses only the host, and returns its Kerberos address type and bytes. The table records calls to that function and to `HostAddress.Parse` in the .NET 10 Release build at `a3b51a7`. These calls perform no network I/O.

| Input | Go result | C# result at `a3b51a7` |
| --- | --- | --- |
| `127.0.0.1:88` | IPv4 `7f000001` | Same |
| `127.0.0.1:`, `127.0.0.1:kdc`, `127.0.0.1:65536` | IPv4 `7f000001` for all three | Rejected all three |
| `[::ffff:127.0.0.1]:x` | IPv4 `7f000001` | Rejected |
| `127.1:88`, `192.168.001.1:88` | Rejected both | Accepted as `127.0.0.1` and `192.168.1.1` |
| `[fe80::1%lo]:88` | Rejected | Accepted as `fe80::1` |
| `127.0.0.1`, `::1:88` | Rejected both | Rejected both |

The Go collection helper also has a duplicate-entry quirk. With two distinct IPv4 addresses A and B, `HostAddressesEqual([A, B], [A, A])` returned true. Reversing the arguments returned false. Each entry in the second list only has to match some entry in the first list of the same length.

On Linux, Go uses the administrative `IFF_UP` flag when collecting local addresses. We compared gokrb5 v8.4.4 and managed revision `d00c021` in a private network namespace with its own sysfs mount. We assigned `192.0.2.9/24` to one end of a virtual Ethernet pair. Both libraries omitted the address while the interface was down, returned it after the interface was brought up with its peer still down, and continued to return it after the peer came up.

### Configured endpoint order after lookup

At managed revision `06ffe52`, standalone consumers set a single KDC and password server directly on the realm and looked up both with DNS disabled. Pinned gokrb5 returned each configured string verbatim. C#'s typed lookups preserved `node.example:88`, normalized `node.example:00088` and `[::1]:0088` to port 88, and applied default ports 88 and 464 to `node.example`. They threw `FormatException` for both `node.example:kerberos` and `node.example:0`. The six inputs distinguish lookup of configured text from parsing an endpoint for a network connection.

At `1201541`, a separate consumer of the packaged C# library called `GetKdcHostsAsync` and `GetPasswordHostsAsync` for those six inputs. All twelve results preserved the configured text byte for byte, matching pinned Go. The loopback DNS comparison and all eleven Linux Release test programs also passed. [Configuration fixture](../tests/Kerberos.Tests/Reference/configuration_raw_hosts_oracle.go)

In gokrb5 v8.4.4, a configured endpoint lookup leaves the chosen realm's backing slice in the reverse of the returned preference order. This applies to KDCs, explicit password servers and the password server list derived from admin servers during parsing. When a realm appears more than once, the KDC lookup selects the last entry and the password lookup selects the first. At managed revision `0f152df`, lookup shuffled a separate array and left the realm's lists in their original order.

The pinned Go module and the managed Release suite each ran 64 consecutive lookups for five cases covering duplicate endpoints, single endpoints, repeated realms, and parsed admin defaults. Each result matched the reverse of the chosen realm's public endpoint list and configuration JSON. Managed readers get a complete snapshot even while another lookup publishes a new order. The managed IPv6 admin fallback keeps a usable endpoint and preserves Go's spelling in JSON. [Fixture and Go oracle](../tests/Kerberos.Tests/Reference/README.md)

### Concurrent reads and writes on the in-memory share

On Linux, two independent sessions from go-smb2 `82da9ad` connected to the Go and managed `mem-backend` examples in turn. A writer created 20 one-byte files, `f00` through `f19`. It then wrote values 1 through 50 at offset zero of `f07` while the reader listed the root 50 times. Every listing on both servers returned the same 20 sorted names with size one. A subsequent read returned byte 50.

Repeating the workload with a directory named `test` and names such as `test/f07` reproduced an upstream path quirk. The example receives SMB paths containing backslashes and parses them using Go slash-path semantics. Both servers consequently listed 21 entries at the root and zero under `test`; both still read the final byte through the name used to write it. This run used the managed host built from `8fcee57`.

All nine Release suites passed again at `a68e359` on Linux x64 and the same Windows Server 2022 and 2025 builds. This revision includes keytab timestamp selection, in-memory directory synchronization, and the Unix directory allocation change. The Linux package check passed for all seven packages and their three independent consumers.

### Standalone client directory EOF and glob cancellation

The Go and C# clients each opened a directory containing a single file named `a.txt` on both the Go and C# local-disk servers. All four pairings returned one name for a two-entry request, reported EOF on the next one-entry request, and returned an empty successful result when asked for all remaining entries. The managed client's positive-count EOF is `EndOfStreamException`. A previously canceled share context produced zero matches for both `docs/a.txt` and `docs/*.txt` on all four pairings. The managed binaries came from `7af3884`.

With `notes[1]/a.txt` as the only candidate, both clients returned no matches for `DirFS("notes[1]").Glob("*.txt")`. On Samba 4.22.10, results and errors agreed for all 24 tested combinations of six root names and four patterns within those roots. Across a broader 134-case comparison, 10 differences arose when pinned Go expanded a root pattern into sibling directories. The managed adapter confines lookup to its configured root. [Client API behavior](../src/Smb.Client/README.md)

### Recursive directory creation with a canceled share

On a temporary Samba 4.19.5 share over Linux loopback, go-smb2 `82da9ad` returned `mkdir` with path `single` for `single`, `top` for `./top/inner/leaf/`, and `top\` for `top//leaf` after canceling the share context. The cause was `context.Canceled` inside `smb2.ContextError`. The managed client previously returned `stat` for the full normalized path. It now matches Go's operation and path for share cancellation and keeps the original `SmbContextException`. Canceling the explicit .NET per-call token still returns `stat` for the full normalized path. [Pinned Go implementation](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/all.go)

Both clients created a three-level directory and succeeded when asked to create it again. A regular file used either as the target or as a parent produced `mkdir` on the file path, with Go `ENOTDIR` and managed `STATUS_NOT_A_DIRECTORY`. Inspection of the share confirmed the directories existed and canceled calls left no new entries. The managed loopback regression also checks that cancellation during `Stat` sends no further requests and that path attribution handles 12,000 nested components. [Client regression](../tests/Smb.Client.Tests/ResponseBufferTests.cs)

### Directory creation and file close on native Windows shares

The pinned Go client at `82da9ad` and the managed client at `7b811cd` each ran five checks against the native SMB file service on Windows Server 2022 (20348.587) and 2025 (26100.32230). Both created a three-component directory, repeated the creation successfully, and returned a `close` path error on the second explicit close of a regular file. On a canceled share, both returned a cancellation error for explicit close and identified the first directory component as the failing `mkdir` path. The managed client then released the still-open handle through `DisposeAsync`. Each guest used a writable temporary share and a disposable local account. [Client close fixture](../tests/Smb.Client.Tests/FileCloseTests.cs)

### Partial stream copies

On Linux, go-smb2 `82da9ad` and the managed client at `4d272dd` each created a file on both the pinned Go server and the managed local-disk server. A source stream supplied the three bytes `abc`, then failed on the next read. Each of the four pairings returned a count of three and the original source error, left the destination position at three, and returned `abc` after close and reopen. The managed comparison used `ReadFromWithResultAsync`. The client suite also checks a destination failure during `WriteToWithResultAsync`. [Stream-copy regression tests](../tests/Smb.Client.Tests/CopyResultTests.cs)

All nine Release suites passed at `4d272dd` on Linux x64, Windows Server 2022 (20348.587), and Windows Server 2025 (26100.32230). The same commit passed the Linux packaging checks for all seven packages and three independent consumers. The Kerberos tests include the public local offsets on decoded keytab and FILE cache entries.

### Local file seek

On Linux, go-smb2 `82da9ad` and the updated managed client each opened a 12-byte file on the pinned Go and managed local-disk servers. All four pairings returned `5` for a seek from the beginning, `3` after seeking back two bytes from the current position, and `10` for a seek two bytes back from the end. After closing the handle, the first two seeks still returned `5` and `3`. They also worked with a canceled share context on an open handle and a closed handle. An invalid origin preserved the offset in both clients. Go returned `os.ErrInvalid` inside `os.PathError`. The managed `SeekAsync` now retains the same operation and path on `SmbPathException`, with `ArgumentOutOfRangeException` for `origin` as its cause. The managed client at `4d272dd` threw `ObjectDisposedException` on the first seek after close on both servers. [Seek regression tests](../tests/Smb.Client.Tests/SeekTests.cs)

At `c87b0ad`, both clients set the position of a twelve-byte file to ten with an end-relative seek, then explicitly closed it. A second end-relative seek in go-smb2 returned a `seek` path error with `STATUS_INVALID_HANDLE` on both repository servers and `STATUS_FILE_CLOSED` on signing-required Samba 4.22.10. Go’s subsequent `File.Sync` succeeded on both repository servers and returned a `sync` path error with `STATUS_FILE_CLOSED` on Samba. Managed `SeekAsync` from the end and `FlushAsync` raised a local `ObjectDisposedException` on all three hosts. A final current-relative seek returned ten in all six client/server pairings. The Samba probe issued its first flush after closing the handle to measure both closed-handle calls in the same session.

Three additional open-handle flushes per client used the same Samba signing policy. Each client accepted a signed success when it was the first reply. When Samba sent an unsigned interim `STATUS_PENDING` before the signed success, each client rejected the flush. Go saw the interim response once and C# saw it twice. The closed-handle result above was measured independently of this server scheduling variation. [Samba signing observations](interop/Linux/README.md)

At `b42c3de`, the same end-relative seek and flush comparison used the public managed `SeekAsync` and `SyncAsync`. All six client/server pairings agreed on positions and peer results after explicit close, including Samba’s `STATUS_FILE_CLOSED` for both operations. [Go and managed seek/sync fixtures](../tests/Smb.Client.Tests/README.md#pinned-go-file-close)

### Recursive deletion on Samba

The managed client at `6e01b30` and go-smb2 `82da9ad` each recursively removed four Samba directory trees with 99, 100, 101, and 205 files in a nested directory. Inspection on the server confirmed that all eight trees were gone. These counts exercise both sides of the client's 100-name enumeration page. At `4d272dd` the managed client propagated the end of enumeration and left the directory in place. The offline regression covers an empty listing after the first delete attempt reports a nonempty directory. [Client regression tests](../tests/Smb.Client.Tests/ResponseBufferTests.cs)

At `71dbd22`, the managed and pinned Go clients mounted the same authenticated loopback disk share and called `Remove` and `RemoveAll` on a missing leaf, a missing nested path, and a child of an existing regular file. Both reported a missing-file error from `Remove` and succeeded at `RemoveAll` with a live share context. The regular file retained its contents. Repeating all six calls with a canceled share context and then an expired share deadline reproduced one difference across all three paths. Go attributed the recursive error to `stat`, and C# attributed it to `remove`. Both attributed the nonrecursive error to `remove`, preserved the normalized path, and distinguished cancellation from deadline expiry.

At `0b1e83b`, the same 18 calls ran in each of the four pairings of the Go and C# clients and disk hosts. All four pairings agreed on operation, normalized path, and error kind. Both clients reported `stat` for recursive removal on a canceled or expired share. The existing file retained its contents on both hosts. The managed scripted tests also exercise cancellation during a server operation and the precedence of an earlier permission or directory-read error. [Regression cases](../tests/Smb.Client.Tests/RemoveTests.cs)

Samba 4.22.10 on the pinned Alpine image also passed the managed client's normal and signing-required profiles for each of SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1 at `6e01b30`. The normal profile used a writable and a read-only share and included server-side copy, Unicode names, and symbolic links. [Interop runner](../tests/Smb.Client.Tests/README.md)

The self-contained managed client at `3765576` repeated the four deletion cases against the native SMB file service on Windows Server 2022 (20348.587) and 2025 (26100.32230). Each guest negotiated SMB 3.1.1 over loopback with a disposable local account. Direct NTFS checks confirmed the deletion of each tree. On both guests an async seek from the beginning of a closed file returned 5 and the subsequent relative seek returned 3.

### Kerberos client reports and service names

At `1bfd97c`, eleven redacted client-report and service-cache fixtures regenerated byte for byte with gokrb5 v8.4.4. An independent comparison printed the same imported FILE cache and single-KDC configuration in both clients. Each report matched byte for byte in UTC (3,263 bytes), Asia/Kathmandu (3,318 bytes), and America/St_Johns (3,318 bytes). The FILE times in the two non-UTC reports retained their local offsets. [Go report fixtures](../tests/Kerberos.Tests/Reference/README.md)

Against the disposable MIT TEST.GOKRB5 KDC, both Go and C# obtained a ticket for `HTTP/host.test.gokrb5`. Both treated `@TEST.GOKRB5` appended to the same string as a literal part of the service name and received KDC error 7. Callers supplying a realm separately can use `GetServiceTicketForRealmAsync`. The six-profile KDC suite passed on Linux for both password and keytab authentication.

All nine Release suites at this revision passed on Linux x64 and native Windows Server 2022 and 2025. The package check built all seven libraries and ran three independent consumers using only the generated local feed.

### Directory notification replies

The same seven loopback cases ran against the Go and C# local-disk servers on Linux and on native Windows Server 2022 and 2025. The interim and final status, async ID relationship, credits, and final response body matched in every case. Adding a file triggered a notification even with a zero filter. A size change was ignored by the file-name filter until a second file was added. A 16-byte result fit exactly and buffers of 15 and zero bytes produced an empty successful reply. The managed Windows run used `1c92583`. [Differential fixture](../tests/Smb.Server.Tests/Reference/change_notify_test.go)

On idle Linux loopback connections the first change was delivered in approximately 500–514 ms by C# and 601 ms by Go. The C# server sends at the watch poll. Delivery latency is recorded as a measurement.

### TCP listen addresses

Go 1.26.0 and the managed server agreed on 19 loopback listen strings on Linux and on Windows Server 2022 and 2025. The comparison checked bind success and the bound IP address. Each process chose its own ephemeral port. Both implementations rejected a bare `127.0.0.1` or `[::1]`, accepted an empty port after a colon, and bound `[::ffff:127.0.0.1]:0` to IPv4 loopback.

Eight legacy IPv4 spellings, including `127.1`, `2130706433`, and `0177.0.0.1`, resolved to loopback on this Linux host and failed on both Windows guests. The Windows tests cover these spellings because the BCL IP parser normalizes them without calling the host resolver. [Listener tests](../tests/Smb.Server.Tests/ListenAddresses.cs)

Eight wildcard forms also passed actual binds with Go 1.26.0 and the C# server at `05daa27`. For the empty string, `:`, `:0`, `[]:`, `0.0.0.0:0`, `[::]:0`, `[::ffff:0.0.0.0]:0` and `[::%1]:0`, each listener reported `::` and accepted connections through both `127.0.0.1` and `::1` on its assigned port. The Linux runs used a network namespace containing only loopback. Windows Server 2022 and 2025 ran the same probes in disposable guests.

### Standalone client metadata on a signed Samba share

At managed revision `097dbcd`, the packaged client and go-smb2 `82da9ad` read the same Samba 4.22.10 share with signing required. A rooted filesystem adapter listed one directory and four files, including filenames starting with U+E000 and U+10000. For each of the five entries, both clients read the listing metadata, called the adapter's stat operation and called stat on an open handle. All 15 observations agreed on the name, order, size, allocation size, permission bits, SMB attributes and last-write instant. Both clients also reported the same volume block size (512), fragment size (2) and total block count.

The fixture set the modification time to Unix nanosecond `1705323723123456700`. In UTC, all 15 timestamps also matched in their local representation. With the client process in America/New_York, Go returned UTC−05:00. In Asia/Kathmandu it returned UTC+05:45. C# returned UTC in both runs. The existing signed-nanosecond assertions passed because they compare instants. [Client metadata field checks](../tests/Smb.Client.Tests/FileTimeTests.cs)

At `4f6fc1e`, the packaged client matched all 16 observations per zone in UTC, America/New_York and Asia/Kathmandu on a fresh signed Samba share. On Windows Server 2022 and 2025, the native Go and packaged C# clients also agreed on winter and summer modification times through path stat, rooted stat and open-handle stat. Each guest ran the probes in Eastern Standard Time, Nepal Standard Time and UTC, giving 18 comparisons per guest. Both returned Eastern offsets of −05:00 in January and −04:00 in July, and +05:45 in Nepal for both dates. Each comparison checked the local clock, offset and Unix nanoseconds. Historical zones with a sub-minute offset remain subject to the BCL's whole-minute offset representation. [Timestamp fixtures and commands](../tests/Smb.Client.Tests/README.md#local-file-timestamps-on-samba)

The open-handle control was run separately on a root-level file with both Go and managed clients against both project hosts. All four pairings succeeded at path stat and rooted stat, then returned the same broken query-info response error at open-handle stat. Both servers encode 84 bytes of FILE_ALL_INFORMATION and both clients require at least 96. The successful open-handle time comparisons above used Samba. [Four-pairing behavior](../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers)

### Server VFS metadata on Linux

At `516c209`, direct callers of the packaged server VFS could observe two disk metadata differences from `d07dc723`. Both `Stat` on an open file and `Enumerate` on its parent returned a modification time ending in `.123456700` for a file set to `2024-01-15 12:00:00.123456789 UTC`. The optional managed `LastWriteTimestamp` was unset. Both Go paths returned all nine fractional digits. A July file ending in `.765432198` similarly came back as `.765432100` in C#. These instants have the same 100 ns FILETIME representation on the SMB wire.

With the process zone set to America/New_York, the Go disk metadata showed UTC−05:00 for the January file and UTC−04:00 for July. In Asia/Kathmandu it showed UTC+05:45 for both. The managed disk and pipe handles returned UTC in each run. Go also samples a newly opened pipe's last-write time before its last-access time. In 10,000 pipe opens in UTC, all Go samples showed that order. C# showed the opposite order in 2,045 opens and equal values in the other 7,955. Equal values are possible at the local clock's resolution. The field ordering follows the two constructors. [VFS metadata contract](../src/Smb.Server/README.md#vfs-timestamps) · [Managed pipe constructor](../src/Smb.Server/Vfs/PipeBackend.cs)

### Server VFS metadata on Windows

On disposable Windows Server 2022 and 2025 guests, pinned Go `d07dc723` and C# `811bb8e` returned identical NTFS modification instants through open-file stat and directory enumeration. The fixture used `2024-01-15T12:00:00.1234567Z` and `2024-07-15T12:00:00.7654321Z`. The table shows the UTC offsets on those instants after starting a fresh process under each guest time zone.

| Guest time zone | Go January | Go July | C# January and July |
| --- | ---: | ---: | ---: |
| Eastern Standard Time | −05:00 | −04:00 | +00:00 |
| Nepal Standard Time | +05:45 | +05:45 | +00:00 |
| UTC | +00:00 | +00:00 | +00:00 |

Newly opened named pipes also reported the guest offset in Go and UTC in C#. In Eastern time, access and write were equal for all 10,000 Go pipe opens on each guest. In C#, access preceded write on 2,458 opens on Server 2022 and 1,978 opens on Server 2025. All remaining pairs were equal. The guest clock resolution affects these counts. Both guests restored their time zone and removed the fixture files before shutdown.
