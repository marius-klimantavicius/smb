# Native Linux SMB interoperability

Managed `f4e150d` completed signed and encrypted NTLMv2 file I/O from Samba `smbclient` across the supported dialects. The encrypted SMB 3.0 and 3.0.2 validation replies matched NEGOTIATE. Samba 4.22.10 completed `get`; Ubuntu 4.19.5 completed byte-exact archive readback and still stopped at the attribute query during `get`. [Loopback results and reproduction](managed-session-protection.md)

The managed host now completes Kerberos mutual authentication with `smbclient`. The signed upload passed with the authentication fix alone. Signed seed download and upload readback passed when the build also included the separate file metadata and compound fixes. [Kerberos SESSION_SETUP verification](kerberos-session-setup.md)

On 2026-11-25, Samba `smbclient` and the independent libsmb2 client presented genuine Samba AD-issued CIFS tickets to both repository servers. Both servers returned signed `STATUS_SUCCESS` in SESSION_SETUP. `smbclient` subsequently reported `NT_STATUS_INTERNAL_ERROR`, and libsmb2 exited with signal 11. Both clients stopped before TREE_CONNECT with either server. The same clients completed signed and encrypted Kerberos file workflows against the Samba AD file service. [Historical Samba CLI run](../../upstream-baseline.md#kdc-and-server-tests)

At `d30ad1b` the Linux kernel CIFS guest completed signed and encrypted SMB 3.0.2 file workflows against the managed host and Samba, including a byte-verified 2 MiB readback, rename, removal, and unmount. Pinned Go stopped at the NTLM challenge in both profiles. [Kernel CIFS results and reproduction](kernel-cifs.md)

The 2026-11-26 rerun reproduced the shared kernel and Kerberos failures and verified signed and encrypted NTLMv2 transfers with libsmb2. It also found and fixed the signing-mode mismatch that prevented `smbclient` from finishing the required-signing tree connection on C#. [Rerun results and commands](release-gates.md)

The rerun at `0cd490b` exercised explicit FLUSH, handle and path metadata, rename, and delete across kernel CIFS, `smbclient`, and libsmb2 with signed and encrypted NTLMv2. [File operation results and transfer hashes](file-service-0cd490b.md)

At `ca8fd93`, the signed and encrypted NTLMv2 userspace results matched `bc01904`. Both revisions reproduce the stat, missing-file compound, download metadata, and alternate-name failures. [Historical userspace results](userspace-file-operations-ca8fd93.md) · [Earlier compatibility trial](libsmb2-file-operations-bc01904.md#compatibility-decision)

The managed metadata corrections on top of `edf04ac` pass libsmb2 handle and path stat, missing-file compounds, and signed and encrypted transfers. Signed `smbclient` downloads both test files and reports the default data stream. [Managed results and live regression](managed-file-operations.md)

## Builds and fixture

| Component | Version or source |
| --- | --- |
| Linux execution host | x86-64, `6.8.0-138-generic`, Docker Engine `28.1.1` |
| Go server | `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, Go `1.26.0`, public example hosts built from a Git archive |
| C# server and client | `dc9d864bba32271e06d29f0bf46c09e22492490e`, built with .NET SDK `10.0.114`, run with .NET `10.0.12` from `mcr.microsoft.com/dotnet/sdk@sha256:240a20b94625153877c8ec4ed0394d3396f243a5663fe74b8f601c31f1dac3fc` |
| Samba AD and `smbclient` | `4.19.5-Ubuntu`, package `2:4.19.5+dfsg-4ubuntu9.8`, Ubuntu base `ubuntu@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3` |
| Independent Linux client | libsmb2 `v6.0.0` (`b9444620ba7f26ed216a663bf2282a9427e36c36`, `libsmb2.so.6.0.0`) with MIT GSSAPI and Kerberos `1.20.1-6ubuntu2.10` |
| Go client for reverse run | `go-smb2` `v1.1.0` (`82da9adcf15307deb147fbe4a0732d0e0b657e2c`), supplemental operations probe, Go `1.26.0` |

An internal Docker bridge isolated the fixture. No ports were published. The hosts each used three disposable disk shares, one per profile, named `share`. Endpoints used TCP 445 inside separate containers for Kerberos, 1445 for signed NTLMv2, and 2445 for encryption-required NTLMv2. Samba AD used its own container and a share restricted to the synthetic `LINUXSMB\probe` user. Kernel CIFS was unloaded and no mount was attempted. The userspace library avoids a host kernel or mount change. [libsmb2 v6.0.0 source](https://github.com/sahlberg/libsmb2/tree/b9444620ba7f26ed216a663bf2282a9427e36c36)

The realm was `LINUX.SMB.TEST`. MIT `kinit` obtained the TGT for `probe@LINUX.SMB.TEST`. `kvno` returned 2 for `cifs/go.linux.smb.test` and `cifs/cs.linux.smb.test`, and 1 for `cifs/dc.linux.smb.test`. `klist -e` reported `aes256-cts-hmac-sha1-96` for both the ticket and its session key for all three CIFS names. `kvno -k` decrypted a fresh ticket with each target keytab and printed `keytab entry valid` for both repository hosts. Each keytab was exported for its exact CIFS principal. Both hosts used their normal AD Kerberos mode with PAC decoding enabled.

## Linux clients against Go and C#

All runs negotiated SMB 3.0.2. The Go and C# hosts advertised signing enabled (`0x0001`). The signed profile requested signing at the client, and file commands that reached the wire carried the signed flag in both directions. Encryption-required hosts advertised capability `0x40` and set SESSION_SETUP flag `0x0004`. The wire observer counted encrypted transforms without decrypting them. SMB 3.0.2 uses AES-128-CCM in these hosts. [Server signing and encryption](../../../src/Smb.Server/README.md#compatibility-decisions)

| Client and profile | Pinned Go host | C# host |
| --- | --- | --- |
| `smbclient`, Kerberos with signing required | Signed SESSION_SETUP `0x00000000`, then client GSS `NT_STATUS_INTERNAL_ERROR`, exit 1 | Same |
| libsmb2, Kerberos with signing required | Signed SESSION_SETUP `0x00000000`, then exit 139, before TREE_CONNECT | Same |
| `smbclient`, NTLMv2 with signing required | Signed TREE_CONNECT, 2 MiB upload, directory listing with file size, rename, and matching on-disk hash. `get` failed in `getattrib` with `NT_STATUS_INVALID_NETWORK_RESPONSE` before READ. `allinfo` failed on the alternate-name query with `NT_STATUS_INVALID_PARAMETER`. | Same |
| libsmb2, NTLMv2 with signing required | Signed TREE_CONNECT, seed read, 2 MiB upload and readback matched the input hash. `stat` failed on the related CREATE/QUERY_INFO/CLOSE response. All three returned `STATUS_ACCESS_DENIED`. The client reported SMB error reply size 8 where it expected 9. | SESSION_SETUP received `STATUS_LOGON_FAILURE` after the NTLM challenge. |
| `smbclient`, encryption-required NTLMv2 | Signed SESSION_SETUP success with encryption required. Encrypted traffic followed. The client reported `NT_STATUS_ACCESS_DENIED` at TREE_CONNECT. | Same |
| libsmb2, encryption-required NTLMv2 | Encrypted TREE_CONNECT, seed read, 2 MiB upload and readback matched the input hash. `stat` failed with the client's `Failed to decrypyt pdu` diagnostic. | SESSION_SETUP received `STATUS_LOGON_FAILURE` after the NTLM challenge. |

In the Kerberos cases, each client sent one SESSION_SETUP with a Kerberos AP-REQ. The hosts use a SPNEGO accept-completed response carrying the Kerberos mechanism OID. Samba AD also returned a Kerberos AP-REP to complete the native GSS exchange. The historical `smbclient` symptom reproduced with both hosts and the independent client reached the same stage. [Go acceptor](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos.go) · [C# acceptor](../../../src/Kerberos/KerberosService.cs) · [Observed session headers](sessions.txt)

At `af5f904` the C# server required `NTLMSSP_NEGOTIATE_NTLM`, Unicode, and Extended Session Security in AUTHENTICATE. The pinned Go server validated the libsmb2 NTLMv2 proof with the capability bit omitted. Samba `smbclient` sent the bit and authenticated against both hosts with the same synthetic account. [libsmb2 AUTHENTICATE encoder](https://github.com/sahlberg/libsmb2/blob/b9444620ba7f26ed216a663bf2282a9427e36c36/lib/ntlmssp.c#L619-L632) · [Go AUTHENTICATE checks](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/ntlmssp/server.go#L79-L111)

## libsmb2 NTLMv2 follow-up

The loopback rerun with libsmb2 v6.0.0 and MIT Kerberos `1.20.1-6ubuntu2.10` observed the same NTLM flags on the pinned Go host and on both C# builds. The C# builds used SDK `10.0.114` and ran on .NET `10.0.14`.

| Message | Flags | `NTLMSSP_NEGOTIATE_NTLM` (`0x00000200`) |
| --- | --- | --- |
| libsmb2 NEGOTIATE (Type 1) | `0x20080227` | Offered |
| Go and C# CHALLENGE (Type 2) | `0x62888235` | Advertised |
| libsmb2 AUTHENTICATE (Type 3) | `0x20088037` | Omitted |

MS-NLMP §2.2.2.5 specifies the NTLM session-security capability bit in Type 1 and Type 2. §2.2.1.3 describes the connection-oriented Type 3 flags as the result of prior negotiation. §1.7 specifies that the authentication version is configured independently. The libsmb2 encoders use distinct flag masks for the first and final messages. The normal client computes the NTLMv2 proof against the server challenge and uses the session base key. [MS-NLMP flags](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/99d90ff4-957f-4c8a-80e4-5bfe5a9a9832) · [AUTHENTICATE_MESSAGE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d32cc-88f9-4483-9bf2-b273055038ce) · [Versioning and capability negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/10691036-e7f7-46d6-8aad-cab283993bd8) · [libsmb2 NEGOTIATE encoder](https://github.com/sahlberg/libsmb2/blob/b9444620ba7f26ed216a663bf2282a9427e36c36/lib/ntlmssp.c#L248-L259) · [libsmb2 NTLMv2 proof and session key](https://github.com/sahlberg/libsmb2/blob/b9444620ba7f26ed216a663bf2282a9427e36c36/lib/ntlmssp.c#L506-L527)

The managed SMB authenticator accepts the omission only if Type 1 and Type 2 both carry the capability bit, Unicode, and Extended Session Security. Type 3 still requires Unicode and Extended Session Security. The authenticator validates the SPNEGO mechanism when a wrapper is present, the NTLMv2 response structure and proof bound to the fresh server challenge, and the transcript MIC when indicated by the response. It rejects additional legs after a successful exchange. The standalone profile still requires the bit in Type 3. The SMB layer continues to enforce session identity, signing, and encryption according to host policy. [Managed NTLM authentication](../../../src/Smb.Authentication/NtlmServer.cs) · [SMB SESSION_SETUP](../../../src/Smb.Server/ServerCommands.cs) · [SMB message protection](../../../src/Smb.Server/ServerConnection.cs)

| SMB 3.0.2 profile | Pinned Go host | Managed host at `af5f904` | Managed host with fix |
| --- | --- | --- | --- |
| Signing required by libsmb2 | Seed read, upload, readback, and disk hashes matched | `STATUS_LOGON_FAILURE` before TREE_CONNECT | Seed read, upload, readback, and disk hashes matched |
| Encryption required by host, `sign&seal` requested by libsmb2 | Seed read, upload, readback, and disk hashes matched | `STATUS_LOGON_FAILURE` before TREE_CONNECT | Seed read, upload, readback, and disk hashes matched |

The seed SHA-256 was `6a9101f073176640a7f42e34d5657f99c1b62df18feea80d5c36bb1cf93b049b`. The 2,097,152-byte upload, readback, and backend file each had SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. The observer recorded signed TREE_CONNECT, READ and WRITE traffic in both directions for the signed profile. For each encrypted host it recorded signed SESSION_SETUP success with flag `0x0004`, followed by encrypted transforms in both directions for the seed read, upload, and readback.

The separate compound `stat` probe remains incomplete. On Go the signed probe returned `STATUS_ACCESS_DENIED` for CREATE, QUERY_INFO, and CLOSE, and libsmb2 reported an error response size of 8 where it expected 9. On C# the signed CREATE succeeded, QUERY_INFO and CLOSE returned `STATUS_INVALID_PARAMETER`, and the 10-second external timeout exited 124. On both encrypted hosts libsmb2 exited 1 with `Failed to decrypyt pdu`.

With an incorrect fixture password, libsmb2 received `STATUS_LOGON_FAILURE` and exited 1 before TREE_CONNECT on both updated C# profiles. The Release solution build and all nine offline test projects passed, including the existing wrong-password, unknown-user, transcript-MIC, malformed-token, mechanism-selection, completed-exchange, and SMB signing and session-isolation checks. [Offline suite commands](../../../README.md#build-and-run)

## Samba AD file service as the target

Samba AD advertised mandatory signing (`0x0003`) and negotiated SMB 3.0.2. With its own AD-issued CIFS ticket, `smbclient` and libsmb2 completed signed TREE_CONNECT, read the seeded file, uploaded 2 MiB, read it back, and retrieved metadata. `smbclient` also listed and renamed the uploaded file. Both completed the upload, readback and metadata checks again when the client requested encryption. The observer counted encrypted transforms in both directions and the client readback and Samba disk hashes matched the input.

In the reverse library run both repository clients used NTLMv2 with signing required. The Go supplemental probe uploaded and read back a 5,400,000-byte Unicode-named file, renamed and copied it, read path and handle metadata, listed nested files, and deleted an ordinary nested file and a directory tree. The three bulk readbacks and the renamed file on disk had SHA-256 `f3a24e1d8daa5d8e3f518e3ee7aebe918efc1fa3989cc3f225666b54d59deb06`. After truncation the four-byte copy readback and Samba disk both had SHA-256 `e870aac15c2bed22ee840d0379a553438bd360f87ecd3570957594ae954885dd`. Share enumeration, FLUSH and one CLOSE reported `signing required`. The signed FLUSH received an unsigned `STATUS_PENDING` before the signed success. [Go supplemental probe](../../../tests/Smb.Client.Tests/Reference/probe-go-reference-operations.go)

The C# `samba-signing` profile passed its signed write, read, handle metadata, delete, disconnect and logoff checks. It asserted the expected client rejection of the unsigned pending FLUSH. The general workflow with client signing also reached bulk write, eight readback slices and handle metadata. That run ended during cleanup with `STATUS_SHARING_VIOLATION` after unsigned pending FLUSH and CLOSE replies. The 2,097,189-byte file left on Samba disk had SHA-256 `8c395e64c4d08ccff280b912d32b35f969be6c78db7afb2d1f4e14a506a9e9ec`. [C# client runner](../../../tests/Smb.Client.Tests/README.md)

| Test data | Length | SHA-256 |
| --- | ---: | --- |
| Seed `native SMB seed` plus LF | 16 | `6a9101f073176640a7f42e34d5657f99c1b62df18feea80d5c36bb1cf93b049b` |
| Byte values 0 through 255 repeated 8,192 times | 2,097,152 | `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938` |

The Kerberos file workflows reach file I/O on Samba AD. For either repository server the highest native Kerberos stage is server-side SESSION_SETUP success. Signed NTLMv2 uploads and listings succeed from `smbclient` against both hosts. The libsmb2 follow-up above verifies native NTLMv2 readback against C#.

## Reproduction

Run the following in a disposable internal network. Install `samba-ad-dc`, `samba-ad-provision`, `smbclient`, `ldb-tools`, `attr`, `krb5-user` and `python3` in the Ubuntu containers. Use the versions and base above. `samba-tool domain provision` generates the Samba configuration in the DC container. Set the container hostname to `dc.linux.smb.test` and remove its stock `smb.conf` before provision.

```bash
samba-tool domain provision --realm=LINUX.SMB.TEST --domain=LINUXSMB \
  --server-role=dc --dns-backend=SAMBA_INTERNAL --host-name=dc \
  --adminpass="$fixture_admin_password" \
  --option='posix:eadb = /var/lib/samba/private/eadb.tdb' \
  --option='server signing = mandatory' --option='server max protocol = SMB3_02'

samba-tool user create probe "$fixture_probe_password"
for host in go cs; do
  account="${host}service"
  spn="cifs/$host.linux.smb.test"
  samba-tool user create "$account" "$fixture_service_password"
  samba-tool spn add "$spn" "$account"
  ldbmodify -H /var/lib/samba/private/sam.ldb <<LDIF
dn: CN=$account,CN=Users,DC=linux,DC=smb,DC=test
changetype: modify
replace: userPrincipalName
userPrincipalName: $spn@LINUX.SMB.TEST
-
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 24
LDIF
  samba-tool domain exportkeytab "/tmp/$host.keytab" --principal="$spn@LINUX.SMB.TEST"
done
```

Append a `[share]` stanza with `path = /fixture/share`, `read only = no` and `valid users = LINUXSMB\probe` to `smb.conf`. Create the disposable directory writable by the fixture user and run `samba --foreground --no-process-group`. Configure MIT clients with `default_realm = LINUX.SMB.TEST`, `dns_lookup_kdc = false`, `dns_lookup_realm = false`, `dns_canonicalize_hostname = false`, `rdns = false`, and `kdc = dc.linux.smb.test` in the realm stanza. Map `.linux.smb.test` to `LINUX.SMB.TEST` in `[domain_realm]`. Put `KRB5CCNAME` on a fresh container-local `FILE:` cache. Use `kinit probe@LINUX.SMB.TEST` followed by `kvno` for each target CIFS name. For wire observation, point the SMB name to the observer and configure the KDC address separately if they would otherwise share a DNS record.

Build Go `./examples/samba-kerberos-auth`, `./examples/ntlm-auth` and `./examples/encrypted` with `GOTOOLCHAIN=go1.26.0 CGO_ENABLED=0 go build`. Build `src/Smb.Host` in Release. Supply a fresh `-dir` or `--dir` for each of the three profiles and its matching `-addr` or `--addr`. Start Go `samba-kerberos-auth` and managed `Smb.Host.dll samba-kerberos-auth` on port 445 with their matching service `-keytab` or `--keytab`. At 1445 and 2445 run the respective `ntlm-auth` and `encrypted` examples with their built-in `WORKGROUP\alice` account. Seed each profile share and the Samba control with `printf 'native SMB seed\n' > seed.txt`. Generate the upload with `python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)) * 8192)' > payload.bin`.

Run [observe.py](observe.py) in each observer container with arguments in `LISTEN:TARGET:PORT` form. The repository hosts used observer DNS aliases `go.linux.smb.test` and `cs.linux.smb.test`, and backend aliases `go-backend` and `cs-backend`. An example route is `445:go-backend:445`. The observer reports command and negotiation metadata, token type, and the Type 1, 2, and 3 NTLM flag words.

Build libsmb2 from its pinned Git archive with `libkrb5-dev` installed. The CMake build used `-DCMAKE_BUILD_TYPE=Debug`, `-DENABLE_EXAMPLES=ON`, and `-DCMAKE_C_STANDARD_LIBRARIES='-lgssapi_krb5 -lkrb5'`. Compile [libsmb2-client.c](libsmb2-client.c) against the installed headers and link `-lsmb2`. The wrapper applies the URL's authentication domain to the library context, reads upload data from standard input, writes downloads to standard output, and reports path `stat` metadata. Its Kerberos get reproduced the standalone upstream `smb2-cat-sync` result. Supply `NTLM_USER_FILE` with `WORKGROUP:alice:secret` only for the disposable NTLMv2 fixture.

```bash
smbclient //go.linux.smb.test/share --use-kerberos=required -N \
  --client-protection=sign -m SMB3_02 --option='client min protocol=SMB3_02' -c 'ls'
libsmb2-client get 'smb://probe@go.linux.smb.test/share/seed.txt?sec=krb5&vers=3.02&sign&timeout=5'

smbclient //go.linux.smb.test/share -p 1445 --use-kerberos=off \
  -U 'WORKGROUP\alice%secret' --client-protection=sign \
  -m SMB3_02 --option='client min protocol=SMB3_02' \
  -c 'get seed.txt got-seed.txt; put payload.bin cli-payload.bin; get cli-payload.bin got-payload.bin; allinfo cli-payload.bin; ls cli-payload.bin; rename cli-payload.bin cli-renamed.bin'

base='smb://WORKGROUP;alice@go.linux.smb.test:1445/share'
options='sec=ntlmssp&vers=3.02&sign&timeout=5'
libsmb2-client get "$base/seed.txt?$options" >got-lib-seed.txt
libsmb2-client put "$base/lib-payload.bin?$options" <payload.bin
libsmb2-client get "$base/lib-payload.bin?$options" >got-lib-payload.bin
cmp payload.bin got-lib-payload.bin
sha256sum got-lib-seed.txt payload.bin got-lib-payload.bin
timeout 10s libsmb2-client stat "$base/lib-payload.bin?$options"
```

Repeat with `cs.linux.smb.test`. For encrypted NTLMv2 use port 2445 and `--client-protection=encrypt` or append `&seal` to the libsmb2 options. Hash `lib-payload.bin` in each server's share directory as well. For the Samba AD control use `dc.linux.smb.test` on 445, Kerberos required, and the same get, put and metadata requests. Check command output, wire summaries and file hashes as well as exit status. A chained `smbclient -c` invocation returned zero after a failed `get` when a later listing succeeded.

Build and run the linked Go supplemental probe using `conn.signing = true`, `conn.dialect = 770`, the synthetic AD user, and `share` in both tree fields. Seed `mounted.txt` with the seed bytes, a writable `metadata.txt`, and directories `nested` and `remove-tree` each with one file. For the managed reverse check use `SMB_CLIENT_PROFILE=samba-signing`, `SMB_CLIENT_DIALECTS=Smb302`, `SMB_CLIENT_SIGNING=1`, and the same AD endpoint, user and share with the existing `interop` runner. Repeat with `SMB_CLIENT_PROFILE=default` for the longer workflow.
