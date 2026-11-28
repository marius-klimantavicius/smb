# Linux interoperability rerun, 2026-11-26

The managed host was built from `7e6e63cc643c981dcb82a84632df52e942ea2d4d` and retested at `ad8c1fb66aba3ccd9303393b10d17b5c816b2091`. The Go server was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0. The pinned standalone Go client was `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. Managed builds used .NET SDK 10.0.114 and runtime 10.0.14.

## Kernel CIFS and mandatory signing

The Ubuntu 6.8.0-138-generic CIFS guest repeated the signed SMB 3.0.2 test with signing enabled on both project hosts. Both returned a SPNEGO-wrapped challenge to the raw NTLMSSP NEGOTIATE. The guest reported `blob signature incorrect` and errno 22 before AUTHENTICATE. Samba answered with raw NTLMSSP, rejected the incorrect password at AUTHENTICATE, and completed the 2 MiB readback, delete and unmount with the valid password. The three backends were empty at exit.

With signing enabled on both project hosts, `smbclient` mounted all three shares. In the existing profile that required C# server signing, the client reported `NT_STATUS_ACCESS_DENIED` after signed success replies to TREE_CONNECT and FSCTL_VALIDATE_NEGOTIATE_INFO. The C# NEGOTIATE reply advertised `0x0003`, while the validation reply reported `0x0001`. At `ad8c1fb` both report `0x0003`, and the signed tree control passes. In a separate required-signing session, `smbclient` uploaded, listed, renamed and deleted a 2 MiB file. A signed libsmb2 readback matched the input and disk hashes, and the share was empty after deletion. The guest still stopped at the NTLM challenge. The server suite checks the validation reply against the signing bits actually advertised and verifies its signature. [Server change](../../../src/Smb.Server/ServerCommands.cs) · [Regression check](../../../tests/Smb.Server.Tests/ServerTests.cs)

```sh
docs/interop/Linux/run-kernel-cifs.sh 7e6e63c smb-ad-client-fixture:ubuntu24
docs/interop/Linux/run-kernel-cifs.sh 7e6e63c smb-ad-client-fixture:ubuntu24 --matched-signing
docs/interop/Linux/run-kernel-cifs.sh ad8c1fb smb-ad-client-fixture:ubuntu24
docs/interop/Linux/run-kernel-cifs.sh ad8c1fb smb-ad-client-fixture:ubuntu24 --matched-signing
dotnet run -c Release --project tests/Smb.Server.Tests/Smb.Server.Tests.csproj
```

The image used for those commands is `sha256:c69a9e00d0f2a0bb3258fd2d6900a2a1fd5c92f8e14d38099d87c5b6b4e57a0c`. The kernel runner's documentation includes build instructions for the equivalent Samba 4.19.5 image. [Kernel fixture](kernel-cifs.md#reproduction)

## Userspace file workflows

Tests reused the isolated Samba AD fixture, wire observer and libsmb2 wrapper. The client container used Samba 4.19.5 Ubuntu package `2:4.19.5+dfsg-4ubuntu9.8`, MIT Kerberos `1.20.1-6ubuntu2.12`, and libsmb2 v6.0.0 at `b9444620ba7f26ed216a663bf2282a9427e36c36`. An internal Docker bridge connected the disposable services without publishing ports. The Go and C# hosts negotiated SMB 3.0.2, advertised signing enabled, and used matching share contents and protection profiles. The Samba AD control required signing and used a dedicated encryption-required share for the encrypted runs.

MIT `kinit` acquired the fixture user's TGT. `kvno -k` validated both repository service keytabs at KVNO 2, and the Samba CIFS ticket used KVNO 1. All three CIFS ticket and session key pairs used AES256-CTS-HMAC-SHA1-96.

| Client and profile | Pinned Go and C# | Samba AD control |
| --- | --- | --- |
| `smbclient`, Kerberos sign or encrypt | Both returned signed SESSION_SETUP success after the AP-REQ. The client returned `NT_STATUS_INTERNAL_ERROR` before TREE_CONNECT. | Both profiles passed upload, readback, metadata, listing, rename and deletion. Samba returned a Kerberos AP-REP. |
| libsmb2, Kerberos sign | Signed SESSION_SETUP success followed by exit 139 before TREE_CONNECT on both. | Seed read, upload, readback and stat passed. |
| libsmb2, Kerberos encrypt | Both Kerberos hosts omitted the encryption capability. The client stopped after NEGOTIATE with an encryption support error. | Encrypted seed read, upload, readback and stat passed. |
| `smbclient`, NTLMv2 sign | Signed upload, listing, rename and deletion passed. `get` failed at `getattrib` before READ, and `allinfo` reported an invalid alternate-name query. | Full workflow passed. |
| libsmb2, NTLMv2 sign | Signed seed read, upload and readback passed. The separate compound stat failed on both. Go returned three `STATUS_ACCESS_DENIED` headers and the client rejected the error body. C# returned successful CREATE followed by two `STATUS_INVALID_PARAMETER` headers and the client reached the 12-second timeout. | Full workflow passed. |
| `smbclient`, NTLMv2 encrypt | Both returned SESSION_SETUP success with encryption required, then the client reported `NT_STATUS_ACCESS_DENIED` at TREE_CONNECT. | Full workflow passed in encrypted exchanges. |
| libsmb2, NTLMv2 encrypt | Encrypted seed read, upload and readback passed. The separate compound stat failed on both with the client's decryption diagnostic. | Full workflow passed in encrypted exchanges. |

All successful bulk readbacks and backend copies matched the 2,097,152-byte input with SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. Signed file I/O carried the signed flag in both directions. The encrypted NTLMv2 repository-host sessions reported flags `0x0004` and exchanged encrypted transforms in both directions. Encrypted transfer files were removed with the disposable fixture.

Start the public hosts on ports 445, 1445 and 2445. Use `share` for signed operations and mount a Samba control share with `smb encrypt = required` for encryption. Set both dialect limits to SMB 3.0.2 in the Samba control and use `--dialect 0302` for the managed host. Set `--require-signing` only for the separate managed mandatory-signing check. Run each `smbclient -c` operation separately to preserve its exit status. The commands below use `target` for the fixture DNS name and `host` for the matching keytab's basename. [Native fixture setup](README.md#reproduction)

```sh
kvno -k "keys/$host.keytab" "cifs/$target"
smbclient "//$target/share" -p 445 -s /dev/null --use-kerberos=required -N --client-protection=sign \
  -m SMB3_02 --option='client min protocol=SMB3_02' -c 'get seed.txt seed.got'
libsmb2-client get "smb://probe@$target/share/seed.txt?sec=krb5&vers=3.02&sign&timeout=5"

smbclient "//$target/share" -p 1445 -s /dev/null --use-kerberos=off -U 'WORKGROUP\alice%secret' \
  --client-protection=sign -m SMB3_02 --option='client min protocol=SMB3_02' -c 'put payload.bin probe.bin'
url="smb://WORKGROUP;alice@$target:1445/share/probe.bin?sec=ntlmssp&vers=3.02&sign&timeout=5"
libsmb2-client put "$url" < payload.bin
libsmb2-client get "$url" > payload.got
cmp payload.bin payload.got
timeout 12s libsmb2-client stat "$url"
```

For encrypted NTLMv2, use port 2445, `--client-protection=encrypt` and append `&seal` to the libsmb2 options. For encrypted Kerberos, retain port 445 and change the same client protection options. Samba AD uses port 445 and the AD fixture account for both authentication methods. The repeat capture pinned `dc.linux.smb.test` to the observer in the client container with `--add-host` and kept the KDC on its separate DNS alias. [Wire observer](observe.py)

### Signed compound stat follow-up

The pinned libsmb2 v6.0.0 client ran the signed SMB 3.0.2 NTLMv2 upload, readback, and stat against both project hosts and a Samba 4.19.5 standalone control with signing enabled. All three uploaded and read back the same 2 MiB payload. For each stat, all three servers returned one compound containing CREATE (`0x0005`), QUERY_INFO (`0x0010`), and CLOSE (`0x0006`), in order, with the request's message IDs 4, 5, and 6.

| Host | CREATE / QUERY_INFO / CLOSE status for the uploaded file | libsmb2 result |
| --- | --- | --- |
| Pinned Go | ACCESS_DENIED / ACCESS_DENIED / ACCESS_DENIED | Immediate error-body parse failure |
| Managed at `8380afe` | SUCCESS / INVALID_PARAMETER / INVALID_PARAMETER | External timeout after 12 seconds |
| Managed trial at `447f49b` | SUCCESS / INVALID_PARAMETER / INVALID_PARAMETER | Immediate `EINVAL` |
| Samba control | SUCCESS / SUCCESS / SUCCESS | Reported size 2,097,152 bytes |

The pinned Go host verified the first command's signature against the entire compound and returned three header-only errors. Its first missing error body was followed by another SMB2 header that libsmb2 read as an error body. The managed host verified each command over its own wire bytes and accepted CREATE. The client's empty-input QUERY_INFO carried a 40-byte body with StructureSize 41, and the inherited parser required 41 bytes. The managed QUERY_INFO returned a complete error, but the skipped CLOSE returned only a header. libsmb2 waited for the fixed eight-byte error body before invoking the final completion callback. [Pinned Go compound handler](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/server.go#L301-L389) · [libsmb2 reply reader](https://github.com/sahlberg/libsmb2/blob/b9444620ba7f26ed216a663bf2282a9427e36c36/lib/socket.c#L503-L549) · [libsmb2 stat completion callback](https://github.com/sahlberg/libsmb2/blob/b9444620ba7f26ed216a663bf2282a9427e36c36/lib/libsmb2.c#L1924-L1937)

The trial at `447f49b` appended an eight-byte SMB2 ERROR body to skipped commands. It returned `ENOENT` for the missing file and `EINVAL` for the existing file. The Go compound loop reserves only the header for a skipped command. The integrated port at `151cda4` retained those bytes and the signed stat timeout. The follow-up below records a second experiment confined to commands skipped after a dispatched operation failed. [SMB2 ERROR response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d4da8b67-c180-47e3-ba7a-d24214ac4aaa)

## Existing comparison suites

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --matrix "$capture/dialect-matrix" --verify --managed-revision ad8c1fb
python3 tests/Smb.Client.Tests/Reference/run-go-reference-suite.py \
  "$go_client" "$go_server" "$capture/upstream-suite" --managed-revision ad8c1fb
```

The 98-case verifier compares stages, errors, byte hashes, share residue and wire counts against `47257f2`. On the initial `7e6e63c` run, all 62 project-host cases matched. Seven Samba cases differed, with one unsigned interim READ and six EOFs during encrypted negotiation. An unchanged retry matched all 98. The full verifier and offline capture verification also passed at `ad8c1fb`. Of the 98 cases, 56 completed through LOGOFF, eight verified bytes and cleanup before LOGOFF failed, and 34 stopped during session setup or tree connect. [Matrix](../../../tests/Smb.Client.Tests/Reference/dialect-matrix.md)

At both revisions the upstream suite reproduced all 35 named outcomes, per-test diagnostics, 33 supplemental observations and disk snapshots against both servers. Each had 22 passes and 13 recorded failures. Samba 4.22.10 passed all 35 tests using the pinned client's `.github/client_conf.json` and `.github/smb.conf` with a disposable loopback endpoint and share directory. The control ran `GOWORK=off GOTOOLCHAIN=go1.26.0 go test -count=1 -json -timeout=60s ./...`. [Upstream inventory and comparisons](../../../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers)

## Integrated SMB rerun at 151cda4

The 2026-11-26 run used Git archives of the integrated managed revision `151cda444abda6c1d6c9f057146ff34ee5586d97` and the experimental build `18efb960f128c206bb4c880cad7b6d72e137d666`. The server pin was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0. The standalone client pin was `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, built with Go 1.22.2 for the matrix and tested with Go 1.26.0 for the upstream suite. The .NET builds used SDK 10.0.114 and runtime 10.0.14 on Ubuntu x86-64 kernel `6.8.0-138-generic` with ext4.

### Dialect matrix and upstream suite

The first matrix at `151cda4` matched all 62 project-host cases. One of the 36 Samba cases, the pinned Go client with SMB 3.0.2 and server-mandatory signing, rejected an unsigned interim READ (`STATUS_PENDING`) as `signing required`. It stopped before readback and left `hello.txt` in that disposable share. The unchanged retry and the run at `18efb96` matched the `47257f238280465c38d0018cb962e537bd5bebb5` verifier and all case records from `23b57be9b7c35cf09bf58507ab0b08254e76868c`. Live and saved-capture verification agreed. There were 56 complete workflows, eight successful file workflows that failed at LOGOFF after cleanup, and 34 connections that stopped at session setup (17) or tree connect (15 signature errors and two EOFs). All 36 Samba cases completed, and all 98 shares were empty on both matched runs. [Stages, policies and payload hash](../../../tests/Smb.Client.Tests/Reference/dialect-matrix.md)

The 35-test upstream suite at SMB 3.0 had 22 passes, 13 failures and zero skips on each project disk host at both managed revisions. Every named result and diagnostic, all 33 supplemental observations, and the pre- and post-run share snapshots matched the checked-in reference and the `36bc1f316cc50a1ac8a7206835c5a3c4f9adede2` replay. Samba 4.22.10 passed 35 of 35 with the upstream `tmp` and read-only `tmp2` shares. The managed Samba profile at `151cda4` passed all five dialects at credit balances 128 and one. The control share was empty after each run. The matrix and suite control used Samba packages `4.22.10-r0` on Alpine image `sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2` with Podman 3.4.2. [Upstream suite runner and recorded results](../../../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers)

### Signed native Linux file workflows

The userspace workflow used Ubuntu `smbclient` package `2:4.19.5+dfsg-4ubuntu9.8`, the repository's libsmb2 wrapper built with libsmb2 v6.0.0 at `b9444620ba7f26ed216a663bf2282a9427e36c36`, and Samba 4.19.5 in image `sha256:c69a9e00d0f2a0bb3258fd2d6900a2a1fd5c92f8e14d38099d87c5b6b4e57a0c`. The clients required signing at SMB 3.0.2 with NTLMv2 and used fresh authenticated disk shares and loopback observers on ephemeral ports. Both project hosts advertised signing enabled in the matched profile. The managed host also ran with server-required signing at both revisions. The Samba control required signing.

On all three hosts, `smbclient` uploaded, listed, renamed and deleted the 2 MiB file, and libsmb2 uploaded and read it back. The uploads and readbacks matched SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. The observer saw signed READ and WRITE exchanges. All shares were empty after cleanup. On both project hosts, `smbclient get` failed at `getattrib` with `NT_STATUS_INVALID_NETWORK_RESPONSE` before READ, and `allinfo` printed `NT_STATUS_INVALID_PARAMETER` for the alternate-name query despite exit zero. Both operations completed on Samba and its `smbclient` readback matched the same hash. [Transfer wrapper](libsmb2-client.c) · [SMB observer](observe.py)

Each libsmb2 stat sent a signed CREATE, QUERY_INFO and CLOSE compound with message IDs 4, 5 and 6. The empty-input QUERY_INFO carried StructureSize 41 in 40 bytes. The project hosts' existing-file results differed at `151cda4` in the same way documented above. The missing-file control also exercised replies to skipped commands.

| Host | Existing-file response statuses | Existing-file client result | Missing-file client result |
| --- | --- | --- | --- |
| Pinned Go | ACCESS_DENIED / ACCESS_DENIED / ACCESS_DENIED | Immediate error-body parse failure | Immediate error-body parse failure |
| Managed `151cda4` | SUCCESS / INVALID_PARAMETER / INVALID_PARAMETER | External timeout, exit 124 at 12 seconds | Immediate error-body parse failure |
| Managed trial `18efb96` | SUCCESS / INVALID_PARAMETER / INVALID_PARAMETER | Immediate `EINVAL`, exit 1 | Immediate `ENOENT`, exit 1 |
| Samba 4.19.5 | SUCCESS / SUCCESS / SUCCESS | Reported 2,097,152 bytes, exit 0 | Immediate `ENOENT`, exit 1 |

The experimental build added an eight-byte SMB2 ERROR body when a previous operation in the compound failed. Both signing profiles then completed the stat call with the errors in the table. The pinned Go server emits a 64-byte header for each skipped command. The release port preserves that wire format. A separate replay opens a missing file and checks exactly where the skipped CLOSE starts, its length and the IDs it echoes. [Shared wire fixture](../../../tests/Smb.Server.Tests/Reference/directory_pages_test.go)

### Signed compound stat after the request parser fix

At `c2d7d7d`, libsmb2 v6.0.0 ran a signed SMB 3.0.2 NTLMv2 stat against the managed server on a temporary disk share. For an existing 2,097,152-byte file it returned exit 1 in 68 ms and reported that QUERY_INFO extended into the next chained response. For an absent file it returned exit 1 in 5 ms while parsing the SMB2 ERROR body. Both requests completed within the timeout. The standalone and compound parser controls ran against both project servers. [Compound replay](../../../tests/Smb.Server.Tests/Reference/README.md#successful-related-file-compounds)

A second run at `1f73a2f` recorded each response header and inspected the returned file size:

| Signed stat target | CREATE / QUERY_INFO / CLOSE status | Command start offsets | NextCommand values |
| --- | --- | --- | --- |
| Managed, existing file | SUCCESS / SUCCESS / SUCCESS | 0 / 160 / 320 | 160 / 160 / 0 |
| Managed, absent file | OBJECT_NAME_NOT_FOUND on all three | 0 / 72 / 136 | 72 / 64 / 0 |
| Pinned Go, either path | ACCESS_DENIED on all three | 0 / 64 / 128 | 64 / 64 / 0 |

For the existing file, the 84-byte information buffer contained the correct size. It began at byte 232 of the frame, 72 bytes into QUERY_INFO. Both encoders write the frame offset. libsmb2 interprets 232 relative to QUERY_INFO, so its calculated end of 316 exceeds that command’s 160-byte extent. For the absent file, CREATE included the eight-byte error body. The following QUERY_INFO and CLOSE were header-only skipped replies. The client encountered the CLOSE header while reading the missing QUERY_INFO error body. [Pinned response encoder](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/fileops.go#L369-L381) · [Managed response encoder](../../../src/Smb.Wire/WireResponses.cs) · [libsmb2 boundary check](https://github.com/sahlberg/libsmb2/blob/b9444620ba7f26ed216a663bf2282a9427e36c36/lib/smb2-cmd-query-info.c#L365-L391)

### Linux kernel CIFS

The diskless Ubuntu guest used kernel `6.8.0-138-generic`, CIFS module `2.47`, `mount.cifs` 7.0, and QEMU/KVM 8.2.2. The repository runner exercised `151cda4` with matched and server-required signing and `18efb96` with server-required signing, using the Samba 4.19.5 image above. The SMB 3.0.2 guest required signing with `sec=ntlmsspi` and used `cache=none`. On both project hosts, the raw NTLMSSP NEGOTIATE received a wrapped challenge and the guest stopped with errno 22 before AUTHENTICATE with either fixture password. Samba answered with a raw challenge, rejected the incorrect password with `STATUS_LOGON_FAILURE` and errno 13, and completed the signed create, 2 MiB write, readback, matching hash, deletion and unmount with the correct password. The companion signed `smbclient` tree session passed on all three hosts in each run. All backends were empty, the guest unloaded CIFS, and the six reserved loopback listeners closed. [Guest and userspace control runner](run-kernel-cifs.sh) · [Guest mount and file checks](kernel-cifs-init.sh)

```sh
# Set capture to a fresh results directory and go_client / go_server to the pinned Git checkouts.
for revision in 151cda4 18efb96; do
    python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
        --matrix "$capture/matrix-$revision" --verify --managed-revision "$revision"
    python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
        --verify-capture "$capture/matrix-$revision/dialect-matrix.json"
    python3 tests/Smb.Client.Tests/Reference/run-go-reference-suite.py \
        "$go_client" "$go_server" "$capture/upstream-$revision" --managed-revision "$revision"
    docs/interop/Linux/run-kernel-cifs.sh "$revision" smb-ad-client-fixture:ubuntu24
done
docs/interop/Linux/run-kernel-cifs.sh 151cda4 smb-ad-client-fixture:ubuntu24 --matched-signing
```

## Server, VFS and host replay at 0cd490b

The server replay used managed revision `0cd490bb47b7e583ce56349e00501523975775e9` and its immediate parent `6b12ea09c74df6b2975f7a84214b14058323aa4d`. The Go checkout was pristine at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. Linux x86-64 kernel 6.8.0-138-generic, ext4, .NET SDK 10.0.114, .NET runtime 10.0.14, and Go 1.26.0 were used.

```sh
(
    cd "$go_server"
    export GOWORK=off GOTOOLCHAIN=go1.26.0
    go test -count=1 -timeout=120s -json ./...
    go test -count=1 -timeout=120s -json -tags integration ./...
)
GOWORK=off tests/Smb.Server.Tests/compare-pinned-go.sh "$go_server"
for project in Smb.Server.Tests Smb.Server.Vfs.Tests Smb.Host.Tests; do
    dotnet run --project "tests/$project" -c Release
done
```

The pristine Go suites passed 38 default tests and 40 with integration, with zero failed or skipped test cases. The full comparison exited zero. It passed six upstream disk conversations, three in-memory conversations, both locking runs, all seven notify cases, all 12 existing and absent CREATE disposition cases, directory and information queries, the four rename cases, and the NTLM file replays. The Go disk fixtures also passed independently, including the mixed notification batch and first-record sampling checks. Both locking runs agreed on the oplock grant and downgrade, lock range outcomes, and reopen and isolation cases. Guest CREATE and oplock acknowledgment flags were `0x09` on Go and `0x01` on managed, as in the earlier locking record. The managed Release server, VFS and host runners each exited zero. The VFS runner guards its native Windows metadata case by OS. The supplemental Go VFS cases, filesystem pattern vectors, in-memory backend oracles, and custom-auth oracle passed. [Server fixtures](../../../tests/Smb.Server.Tests/Reference/README.md) · [VFS fixtures](../../../tests/Smb.Server.Vfs.Tests/Reference/README.md) · [Host fixtures](../../../tests/Smb.Host.Tests/Reference/README.md)

### Open file rename and CLOSE

Build each managed revision from a separate Git archive using `dotnet build tests/Smb.Server.Tests -c Release`. Overlay `directory_pages_test.go` and `rename_open_test.go` from the server reference directory into `smb/server` in the pinned Go checkout. Run the same oracle against Go in process and against each managed build started with `dotnet Smb.Server.Tests.dll --serve-go-fixture "$share"`. For the managed runs, set `SMB_FIXTURE_ROOT` to that temporary share and `SMB_FIXTURE_ENDPOINT` to the printed loopback address. From the pinned Go checkout, the oracle command is `GOWORK=off GOTOOLCHAIN=go1.26.0 go test -count=1 -timeout=30s -v -overlay "$overlay" -run '^TestPortRenameOpenFile$' ./smb/server`.

| SET_INFO rename on the original FileId | Parent | Fixed managed and pinned Go |
| --- | --- | --- |
| Same existing name, replace disabled | `0xc0000035` | `0xc0000035` |
| Same existing name, replace enabled | `0x00000000` | `0x00000000` |
| Move to `.moved` | `0x00000000` | `0x00000000` |
| Same original name after the move, replace disabled | `0xc0000035` | `0xc0000034` |
| Same original name after the move, replace enabled | `0x00000000` | `0xc0000034` |

The parent exited 1 with those four status mismatches across the renamed and renamed-pending cases. The fixed revision and Go each exited zero with all four cases passing. QUERY_INFO reported the payload size and exact DeletePending byte. Clearing FILE_DISPOSITION_INFORMATION returned success and changed the byte from 1 to 0. READ on the original FileId returned the exact seed, including after the move. CLOSE succeeded with the 60-byte body, flags zero, and allocation and end-of-file sizes equal to the seed length. A later READ on that FileId returned `STATUS_INVALID_HANDLE` (`0xc0000008`). CLOSE deleted the unmoved pending file, preserved the cleared file and its contents, and left both moved files at their new names with the original paths absent and the seed bytes intact. [Rename oracle](../../../tests/Smb.Server.Tests/Reference/rename_open_test.go)

### NTLM file replay on the wire

For the tagged replay, the two integration tests were redirected to disposable disk-share hosts through the loopback observer. Go used the pinned `examples/ntlm-auth` and `examples/encrypted` binaries. Managed used the corresponding public host modes with `--require-signing` for the signed capture. Both used the public examples' fixture domain `WORKGROUP`. Each replay ran `GOWORK=off GOTOOLCHAIN=go1.26.0 go test -count=1 -timeout=30s -v -tags integration -overlay "$overlay" -run '^TestIntegration_(ReferenceClient|Encrypted)$' ./smb/server`, selecting the case for the active host mode. [Observer](observe.py) · [Integration overlay](../../../tests/Smb.Server.Tests/compare-pinned-go.sh)

Both hosts negotiated SMB 3.0.2 and passed exact readback of 32 signed bytes and 34 encrypted bytes. The signed captures each had one signed WRITE exchange and two signed READ exchanges, with success for the data and `STATUS_END_OF_FILE` for the final read. The encrypted captures reported SESSION_SETUP flags `0x0004` and used transforms for file I/O. The Go replay carried 13 request transforms and 12 response transforms, followed by a plaintext unsigned LOGOFF reply. The managed replay carried 13 transforms in each direction, including the LOGOFF reply. All four backing directories were empty at the end. [Recorded encrypted LOGOFF behavior](../../../tests/Smb.Client.Tests/Reference/dialect-matrix.md)

## Signed and encrypted READ and WRITE at `26bcc98`

On Linux, libsmb2 v6.0.0 completed all six SMB 3.0.2 NTLMv2 transfers against managed `26bcc98`, Go `d07dc723`, and Samba 4.22.10. Each host ran once with signing and once with encryption. The observer recorded signed READ and WRITE requests and replies in the signing runs and SMB encryption transforms in both directions in the encryption runs. On each host the 2 MiB upload, flushed backing file and SMB readback matched SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. All six temporary shares were empty after teardown. [Client commands and content fixture](file-service-0cd490b.md#reproduction-and-cleanup)

## Integrated SMB Release checks at `add417e`

On 2026-11-26, the Linux x64 worktree at `add417e356dfe76fc70f24ab76f01fe8552eae3e` passed all nine SMB Release executables and the cryptography rerun with `DOTNET_EnableHWIntrinsic=0`. The run used kernel `6.8.0-138-generic`, .NET SDK `10.0.114`, and runtime `10.0.14`. The client suite ran the new mount-path fixture, including Unicode TREE_CONNECT path bytes and invalid path handling. The wire suite passed 79 pinned Go vectors. [Mount-path fixture](../../../tests/Smb.Client.Tests/MountPathsTests.cs)

The standard verifier exited zero. Its locked Release solution build reported zero warnings and errors. It verified seven NuGet packages and the three fresh-feed consumers for `Kerberos`, `Smb.Client`, and `Smb.Server`. Both framework-dependent host layouts, the directory publish and the single-file bundle, passed the help smoke test and carried all 22 byte-matched notice and license files. [Packaging verifier](../../../tests/packaging/verify.py)

Run from the candidate checkout. The packaging verifier builds the Release executables before the suite loop.

```bash
(
    set -uo pipefail
    git rev-parse HEAD
    python3 tests/packaging/verify.py --configuration Release || exit $?
    status=0
    for suite in Authentication Client.Consumer Client Cryptography Host Server Server.Vfs Transport Wire; do
        name="Smb.$suite.Tests"
        dotnet "tests/$name/bin/Release/net10.0/$name.dll"
        result=$?
        printf '%s exit %s\n' "$name" "$result"
        if (( result != 0 )); then status=1; fi
    done
    DOTNET_EnableHWIntrinsic=0 dotnet tests/Smb.Cryptography.Tests/bin/Release/net10.0/Smb.Cryptography.Tests.dll
    result=$?
    printf 'Software-only SMB cryptography exit %s\n' "$result"
    if (( result != 0 )); then status=1; fi
    exit "$status"
)
```

A supplemental fresh-feed consumer confirmed the public parameterless `SmbFileStat` constructor by direct construction, a generic `new()` constraint, and reflection. All three calls returned an empty name, zero sizes and attributes, and four zero timestamps with UTC offsets. The restored .NET 10 package DLL matched the Release assembly byte for byte.

```bash
(
set -e
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
for package in Smb.Authentication Smb.Cryptography Smb.Transport Smb.Wire Smb.Client; do
    dotnet pack "src/$package" -c Release --no-build -o "$scratch/feed"
done
cat > "$scratch/Probe.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Smb.Client" Version="1.0.0" />
  </ItemGroup>
</Project>
EOF
cat > "$scratch/Program.cs" <<'EOF'
using System;
using Smb.Client;

var constructor = typeof(SmbFileStat).GetConstructor(Type.EmptyTypes)
    ?? throw new InvalidOperationException("Missing public parameterless constructor.");
CheckZero(new SmbFileStat());
CheckZero(Create<SmbFileStat>());
CheckZero((SmbFileStat)constructor.Invoke(null));
Console.WriteLine("Packaged SmbFileStat constructor passed.");

static T Create<T>() where T : new() => new T();

static void CheckZero(SmbFileStat stat)
{
    if (stat.Name != "" || stat.Size != 0 || stat.EndOfFile != 0 ||
        stat.AllocationSize != 0 || stat.FileAttributes != 0 ||
        !stat.CreationTime.EqualsExact(default) || !stat.LastAccessTime.EqualsExact(default) ||
        !stat.LastWriteTime.EqualsExact(default) || !stat.ChangeTime.EqualsExact(default))
        throw new InvalidOperationException("Unexpected default file metadata.");
}
EOF
dotnet restore "$scratch/Probe.csproj" --source "$scratch/feed" --packages "$scratch/cache"
dotnet run --project "$scratch/Probe.csproj" -c Release --no-restore
cmp src/Smb.Client/bin/Release/net10.0/Smb.Client.dll \
    "$scratch/cache/smb.client/1.0.0/lib/net10.0/Smb.Client.dll"
)
```

## Integrated SMB Release checks at `2c11a22`

On 2026-11-26, the Release loop ran from a clean Git archive of `2c11a221b604ea199198403868923cae3fb17bae` on Linux x64 with kernel `6.8.0-138-generic`, ext4, glibc 2.39, tzdata 2026e, .NET SDK 10.0.114 and runtime 10.0.14. [Release loop](#integrated-smb-release-checks-at-add417e)

| Release executable | Exit |
| --- | ---: |
| `Smb.Authentication.Tests` | 0 |
| `Smb.Client.Consumer.Tests` | 0 |
| `Smb.Client.Tests` | 0 |
| `Smb.Cryptography.Tests` | 0 |
| `Smb.Host.Tests` | 0 |
| `Smb.Server.Tests` | 0 |
| `Smb.Server.Vfs.Tests` | 0 |
| `Smb.Transport.Tests` | 0 |
| `Smb.Wire.Tests` (79 pinned Go vectors) | 0 |
| `Smb.Cryptography.Tests` with `DOTNET_EnableHWIntrinsic=0` | 0 |

`python3 tests/packaging/verify.py --configuration Release` exited 0. The locked solution build reported zero warnings and errors. All seven NuGet packages and the three out-of-process fresh-feed consumers (`Kerberos`, `Smb.Client`, and `Smb.Server`) passed. The client consumer used a separate published host and left its temporary share empty. The server consumer exercised nullable pipe callbacks. Both framework-dependent host layouts passed `--help` and contained 22 byte-matched notice and license files each. Packing reported missing readmes for `Smb.Cryptography` and `Smb.Transport`. [Distribution verifier](../../../tests/packaging/verify.py)

The VFS runner printed `PASS Local error identity and path operations after close`. The host runner completed its memory backend checks, including short reads, zero counts at and beyond EOF, and `STATUS_END_OF_FILE` for a zero-byte SMB READ. Against pinned go-smb-server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, `TestPortLocalClosedHandle` and all three `TestMemoryBackend*Oracle` cases passed with Go 1.26.0. [Closed-handle fixture](../../../tests/Smb.Server.Vfs.Tests/Reference/README.md#closed-local-handles) · [Memory fixtures](../../../tests/Smb.Host.Tests/Reference/README.md#in-memory-backend)

Go 1.22.2 regenerated the file-time vectors from the checksum-verified go-smb2 `v1.1.0` archive (pin `82da9adcf15307deb147fbe4a0732d0e0b657e2c`). `cmp` exited 0 for all 17 cases (six read and 11 write), 2,593 bytes, with SHA-256 `862dd6542b9d11924d51d61761da8f8134cf946a048315c01579778c2858a16c`. Separate managed `exact-local-offsets` invocations for `America/New_York`, `Asia/Kolkata`, and `Asia/Manila` each exited 0. [File-time fixture and generator](../../../tests/Smb.Client.Tests/README.md#pinned-go-file-timestamp-vectors)

## Integrated SMB Release checks at `c9b3706`

On 2026-11-26, a clean Git archive of `c9b3706790de1cb8de2f73b0c661a4f0e03ac279` passed the nine SMB Release executables and the software-only cryptography rerun on Linux x64. The run used kernel `6.8.0-138-generic`, ext4, glibc 2.39, tzdata 2026e, .NET SDK 10.0.114 and runtime 10.0.14. [Release loop](#integrated-smb-release-checks-at-add417e)

| Release executable | Exit |
| --- | ---: |
| `Smb.Authentication.Tests` | 0 |
| `Smb.Client.Consumer.Tests` | 0 |
| `Smb.Client.Tests` | 0 |
| `Smb.Cryptography.Tests` | 0 |
| `Smb.Host.Tests` | 0 |
| `Smb.Server.Tests` | 0 |
| `Smb.Server.Vfs.Tests` | 0 |
| `Smb.Transport.Tests` | 0 |
| `Smb.Wire.Tests` (79 pinned Go vectors) | 0 |
| `Smb.Cryptography.Tests` with `DOTNET_EnableHWIntrinsic=0` | 0 |

`python3 tests/packaging/verify.py --configuration Release` exited 0 on a second clean archive of the same revision. The locked solution build reported zero warnings and errors, and all ten invocations above passed again from that build. All seven NuGet package checks and all three fresh-feed consumers (`Kerberos`, `Smb.Client`, and `Smb.Server`) passed. The directory and single-file host layouts each passed `--help` and included 22 byte-matched license and notice files. NuGet reported missing readmes for `Smb.Cryptography` and `Smb.Transport`.

The first verifier run exited 1 after the Kerberos consumer exited 134. Its loopback HTTP redirect check timed out waiting for `/end` after sending the 303 response. The build, seven package checks and both host layouts had passed by that point. The same verifier command completed on retry. [Distribution verifier](../../../tests/packaging/verify.py) · [Redirect check](../../../tests/packaging/KerberosConsumer.cs#L309-L317)

## Integrated SMB Release checks at `b30b43a`

On 2026-11-26, a clean Git archive of `b30b43ad481961f201b9caa3db4833b61a9e8364` passed all nine SMB Release executables on Linux x64 with kernel `6.8.0-138-generic`, ext4, .NET SDK 10.0.114, and runtime 10.0.14. Authentication, Client.Consumer, Client, Cryptography, Host, Server, Server.Vfs, Transport, and Wire each exited 0. Cryptography also exited 0 with `DOTNET_EnableHWIntrinsic=0`. The client suite exercised buffered copies across unequal negotiated I/O limits. Transport passed 30 cases, and Wire passed 79 pinned Go vectors. [Release loop](#integrated-smb-release-checks-at-add417e) · [Copy fixture](../../../tests/Smb.Client.Tests/CopyResultTests.cs)

The Release distribution verifier exited 0. The locked build reported zero warnings and errors. All seven NuGet packages and all three fresh-feed consumers passed. The directory and single-file host layouts both passed `--help` and carried 22 byte-matched license and notice files each. Packing reported missing readmes for `Smb.Cryptography` and `Smb.Transport`. [Distribution verifier](../../../tests/packaging/verify.py)

The fresh-package public wire and transport consumer exited 0 after resolving all 345 API mappings and checking the packet and stream examples from the 85-row Go oracle output. Go 1.26.0 generated the inventory and examples from server pin `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. The pinned Go wire suite passed. [Public API audit](../../wire-transport-api/README.md#regenerate)

## Integrated native SMB service at `20ea2e5`

On Linux x64, a clean archive of `20ea2e55c12e4d2e0f0f585cb45fc6085e874791` built with `dotnet build Smb.slnx -c Release -p:RestoreLockedMode=true`. All nine SMB Release executables passed on their first run. The software-only cryptography rerun passed with `DOTNET_EnableHWIntrinsic=0`. All three Kerberos executables also passed. The HTTP redirect fixture in `Kerberos.Tests` initially saw a premature end of response and passed on retry using the same binary.

The Release packaging verifier exited zero for all seven packages, three fresh-feed consumers and two published host layouts. The full pinned server replay exited zero, including the locking, directory, credits, file metadata, and authentication checks. Its signed filesystem-information fixture verifies the managed server’s 255-character filename component limit and pinned Go’s value of six separately.

```sh
python3 tests/packaging/verify.py --configuration Release
bash tests/Smb.Server.Tests/compare-pinned-go.sh /path/to/pinned/go-smb-server
```

At `e481b4f`, after adding the directory record layout requested by Linux CIFS, all nine SMB Release executables, software-only cryptography, the Release package verifier, and the full pinned server replay passed again. The Windows BindFlt probe exercised the names-only directory layout on `20ea2e5`. [Windows result](../windows-bindlink.md#combined-main-recheck)
