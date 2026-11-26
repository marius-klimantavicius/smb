# Linux interoperability rerun, 2026-11-26

The managed host was built from `7e6e63cc643c981dcb82a84632df52e942ea2d4d` and retested at `ad8c1fb66aba3ccd9303393b10d17b5c816b2091`. The Go server was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0. The pinned standalone Go client was `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. Managed builds used .NET SDK 10.0.114 and runtime 10.0.14.

## Kernel CIFS and mandatory signing

The Ubuntu 6.8.0-138-generic CIFS guest repeated the signed SMB 3.0.2 test with signing enabled on both project hosts. Both returned a SPNEGO-wrapped challenge to the raw NTLMSSP NEGOTIATE. The guest reported `blob signature incorrect` and errno 22 before AUTHENTICATE. Samba answered with raw NTLMSSP, rejected the incorrect password at AUTHENTICATE, and completed the 2 MiB readback, delete and unmount with the valid password. The three backends were empty at exit.

With signing enabled on both project hosts, `smbclient` mounted all three shares. In the existing profile that required C# server signing, the client reported `NT_STATUS_ACCESS_DENIED` after signed success replies to TREE_CONNECT and FSCTL_VALIDATE_NEGOTIATE_INFO. The C# NEGOTIATE reply advertised `0x0003`, while the validation reply reported `0x0001`. At `ad8c1fb` both report `0x0003`, and the signed tree control passes. In a separate required-signing session, `smbclient` uploaded, listed, renamed and deleted a 2 MiB file. A signed libsmb2 readback matched the input and disk hashes, and the share was empty after deletion. The guest still stopped at the NTLM challenge. The server suite checks the validation reply against the signing bits actually advertised and verifies its signature. [Server change](../../../src/Smb.Server/ServerCommands.cs) · [Regression check](../../../tests/Smb.Server.Tests/Program.cs)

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

The trial at `447f49b` appended an eight-byte SMB2 ERROR body to skipped commands. It returned `ENOENT` for the missing file and `EINVAL` for the existing file. The Go compound loop reserves only the header for a skipped command. The release port retains those bytes, so this trial is recorded separately. The signature-validation difference and the resulting signed stat timeout remain open. [SMB2 ERROR response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d4da8b67-c180-47e3-ba7a-d24214ac4aaa)

## Existing comparison suites

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py \
  --matrix "$capture/dialect-matrix" --verify --managed-revision ad8c1fb
python3 tests/Smb.Client.Tests/Reference/run-go-reference-suite.py \
  "$go_client" "$go_server" "$capture/upstream-suite" --managed-revision ad8c1fb
```

The 98-case verifier compares stages, errors, byte hashes, share residue and wire counts against `47257f2`. On the initial `7e6e63c` run, all 62 project-host cases matched. Seven Samba cases differed, with one unsigned interim READ and six EOFs during encrypted negotiation. An unchanged retry matched all 98. The full verifier and offline capture verification also passed at `ad8c1fb`. Of the 98 cases, 56 completed through LOGOFF, eight verified bytes and cleanup before LOGOFF failed, and 34 stopped during session setup or tree connect. [Matrix](../../../tests/Smb.Client.Tests/Reference/dialect-matrix.md)

At both revisions the upstream suite reproduced all 35 named outcomes, per-test diagnostics, 33 supplemental observations and disk snapshots against both servers. Each had 22 passes and 13 recorded failures. Samba 4.22.10 passed all 35 tests using the pinned client's `.github/client_conf.json` and `.github/smb.conf` with a disposable loopback endpoint and share directory. The control ran `GOWORK=off GOTOOLCHAIN=go1.26.0 go test -count=1 -json -timeout=60s ./...`. [Upstream inventory and comparisons](../../../tests/Smb.Client.Tests/README.md#pinned-go-smb2-suite-against-both-servers)
