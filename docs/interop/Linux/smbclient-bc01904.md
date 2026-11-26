# Linux smbclient application interoperability at bc01904

The 2026-11-26 run compared managed `bc019045ffb8463a14fbfa463bc6878396ba8a7d`, Go `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, and Samba 4.19.5-Ubuntu with native `smbclient` from Ubuntu package `2:4.19.5+dfsg-4ubuntu9.8`. Every connection offered and negotiated SMB 3.0.2. The managed and pinned Go hosts matched at the tested application stages. Samba completed all four authenticated profiles through file readback, metadata, and cleanup. [Stage results and wire excerpts](smbclient-bc01904.txt)

| Profile | Pinned Go and managed | Samba control |
| --- | --- | --- |
| NTLMv2, client-required signing | Wrong password failed during SESSION_SETUP. Valid credentials reached signed TREE_CONNECT and negotiate validation. Upload and delete passed. Both `get` attempts stopped at the attribute query before READ. `allinfo` stopped at the alternate-name query. | Same authentication and tree controls. Upload, both downloads, metadata, and delete passed. |
| NTLMv2, encryption required | Wrong password failed during SESSION_SETUP. Valid credentials reached SESSION_SETUP success, then encrypted TREE_CONNECT and negotiate validation. The client rejected the validation result and returned `NT_STATUS_ACCESS_DENIED` before file commands. | Same password rejection. With valid credentials, tree and file commands passed over encryption. |
| Kerberos, client requests signing or encryption | A signed SESSION_SETUP success followed the AP-REQ. The client reported `NT_STATUS_INTERNAL_ERROR` before TREE_CONNECT in both profiles. | SESSION_SETUP returned an AP-REP, and the client proceeded through tree and file operations with each requested protection mode. |

With valid NTLMv2 credentials, the missing-share probe returned `NT_STATUS_BAD_NETWORK_NAME` on all three hosts in both protection modes. In the separate managed server-required signing profile, NEGOTIATE and FSCTL_VALIDATE_NEGOTIATE_INFO both reported security mode `0x0003`. The client connected successfully and the file results matched the ordinary signed managed profile.

## File metadata and readback

The signed `get` sent a 41-byte file QUERY_INFO request for class 18 (`FileAllInformation`) with a 65,535-byte output limit. Go and managed returned signed success with 84 bytes of information for both the seed and the uploaded file. The response body was 92 bytes including the eight-byte QUERY_INFO prefix. Samba returned 118 information bytes for `seed.txt` and 148 for `roundtrip-long-name.bin`, and the client reached READ. The project hosts use the same short FileAllInformation layout. The client reported `getattrib: NT_STATUS_INVALID_NETWORK_RESPONSE` and left zero-byte local files on both hosts. [Pinned Go query handler](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/queryinfo.go) · [Pinned Go encoder](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/wire/fileops.go) · [Managed encoder](../../../src/Smb.Wire/WireResponses.cs)

The signed `allinfo` first asked for class 21 (`FileAlternateNameInformation`). Both project hosts returned signed `STATUS_INVALID_PARAMETER`. The client printed the alternate-name error and exited 0. Samba returned `RRGT8S~3.BIN`, then served class 18 and class 22 (`FileStreamInformation`) and reported a 2,097,152-byte data stream. [Managed query handler](../../../src/Smb.Server/ServerCommands.cs)

All completed uploads matched the 2 MiB payload byte for byte on disk. Both project hosts completed signed upload and cleanup with the usual signing profile, and managed also did so with server-required signing. Samba's four successful profiles matched the seed and payload exactly on download and removed the upload through SMB.

## Encrypted tree validation

The encrypted NTLMv2 hosts both advertised capabilities `0x00000044` and returned signed SESSION_SETUP success with flag `0x0004`. The relay saw two encrypted requests and two encrypted replies before the client printed `tree connect failed: NT_STATUS_ACCESS_DENIED`. Diagnostic builds of both servers logged success for encrypted TREE_CONNECT and FSCTL_VALIDATE_NEGOTIATE_INFO. The latter reply contained capabilities `0x00000004`, omitting the advertised encryption bit `0x40`.

A temporary diagnostic managed build returned `0x00000044` from the validation control while preserving the encrypted profile. The encrypted tree probe then exited 0, and `get` and `allinfo` reached the same two metadata limits as the signed profile. The wire observer counted encrypted transforms and the server diagnostics recorded the validation fields before sealing. [Pinned Go validation handler](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/server/lock_ioctl.go) · [Managed validation handler](../../../src/Smb.Server/ServerCommands.cs)

## Kerberos SMB profile

The Samba AD fixture issued CIFS tickets in `LINUX.SMB.TEST`. MIT `kvno -k` checked the Go and managed service tickets against their exported keytabs at KVNO 2. Both service tickets and their session keys used AES256 CTS HMAC SHA1-96. The native client required Kerberos and used the existing Samba AD profile with PAC decoding on both project servers. Each successful SMB SESSION_SETUP from those hosts carried a 22-byte SPNEGO accept-completed token without an AP-REP. The Samba control returned an AP-REP and completed the signed and encrypted workflows. [Kerberos fixture setup](README.md#reproduction)

## Reproduction

Use the documented public host modes and an internal disposable Samba network. The project hosts and TCP relays listened on ephemeral loopback ports. Samba ran in two containers on an internal bridge with no published ports. Set `endpoint` to the fixture's SMB name, `port` to the loopback relay, and `share` to its test share. Copy `seed.txt` into each backing share before running the commands. Run each command in a separate process so a later command cannot mask an earlier error. Observe SMB headers with the repository relay and compare downloads and on-disk uploads with `cmp`. [Samba control setup](file-service-0cd490b.md#reproduction-and-cleanup) · [Header observer](observe.py)

```sh
printf 'native SMB seed\n' > seed.txt
python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)) * 8192)' > payload.bin

for command in 'quit' 'get seed.txt seed-read.bin' \
    'put payload.bin roundtrip-long-name.bin' \
    'get roundtrip-long-name.bin payload-read.bin' \
    'allinfo roundtrip-long-name.bin' 'del roundtrip-long-name.bin'; do
    timeout 15s smbclient "//$endpoint/$share" -I 127.0.0.1 -p "$port" -s /dev/null \
        -m SMB3_02 --option='client min protocol=SMB3_02' \
        --use-kerberos=off -A "$credentials" --client-protection="$protection" -c "$command"
done
```

Use a known-wrong fixture credential file with `quit` for the password control, and use the absent share name with valid credentials for the tree control. For Kerberos use the fixture `KRB5_CONFIG` and `KRB5CCNAME`, give the CIFS service DNS name as `endpoint`, and replace the NTLM options with `--use-kerberos=required -N`. Run each authentication mode with `protection=sign` and `protection=encrypt`. For encrypted NTLMv2 use the `encrypted` project host mode and a Samba share that requires encryption. Repeat the signed managed test with host option `--require-signing`.

The Release solution build, all 12 offline test projects, and the pinned Go server comparison passed. The comparison included the repository's signed and encrypted reference-client integrations and signed SMB Kerberos replay. The retained evidence contains stage results, wire metadata, and hashes. [Repository build and offline suite](../../../README.md#build-and-run) · [Pinned Go comparison](../../../tests/Smb.Server.Tests/compare-pinned-go.sh)
