# Kerberos mutual authentication with smbclient

On 2026-11-27, Samba `smbclient` 4.19.5 completed Kerberos mutual authentication and signed SMB 3.0.2 file I/O against the managed host. The signed upload passed with the SESSION_SETUP change alone. Download and readback also needed the separate metadata and compound fix in `27b4c9551d5fe78fa2756a1edf555fbcc170e9d3`.

| Build on `c62be2b` | Native result with Kerberos and signing required |
| --- | --- |
| Baseline | Signed SESSION_SETUP success with a SPNEGO completion token. `smbclient` exited 1 with `NT_STATUS_INTERNAL_ERROR` before TREE_CONNECT. |
| SESSION_SETUP fix | Signed SESSION_SETUP carried an AP-REP. Signed TREE_CONNECT and WRITE succeeded, and the 2 MiB upload matched the backing file. Both downloads stopped before READ with `getattrib: NT_STATUS_INVALID_NETWORK_RESPONSE` after a signed QUERY_INFO success. |
| SESSION_SETUP fix with `27b4c95` | Signed TREE_CONNECT, seed READ, upload WRITE, and upload READ succeeded. Both downloads matched their inputs and the uploaded file matched the backing file. |

The SESSION_SETUP response wraps the AP-REP in SPNEGO after the existing service verification succeeds. The reply repeats the verified authenticator timestamp and uses the ticket session key to encrypt a fresh acceptor subkey. For the mutual context, the adapter passes the first 16 bytes of that subkey to SMB key derivation. [Kerberos AP-REP](https://www.rfc-editor.org/rfc/rfc4120.html#section-3.2.4) · [Kerberos GSS context keys](https://www.rfc-editor.org/rfc/rfc4121.html#section-2) · [SMB server authentication](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5ed93f06-a1d2-4837-8954-fa8b833c2654)

With encryption required, the patched host returned signed SESSION_SETUP success with an AP-REP and session flag `0x0004`. Encrypted traffic followed in both directions. The client then reported `NT_STATUS_ACCESS_DENIED` during tree setup. This matches the stage of the previously documented encrypted negotiate-validation failure. [Encrypted negotiate validation](smbclient-bc01904.md#encrypted-tree-validation)

## Fixture and verification

The test used Samba AD and `smbclient` package `2:4.19.5+dfsg-4ubuntu9.8`, MIT Kerberos `1.20.1-6ubuntu2.12`, and .NET SDK `10.0.114`. An internal Docker bridge with no published ports isolated the AD realm, native client, relay, and disposable managed shares. MIT `kvno -k` confirmed KVNO 2 for the fixture CIFS principal. The service ticket and its session key used AES256 CTS HMAC SHA1-96. The relay printed SMB command metadata and token types. [Relay](observe.py)

| Byte comparisons | SHA-256 |
| --- | --- |
| 16-byte seed and its download | `6a9101f073176640a7f42e34d5657f99c1b62df18ea80d5c36bb1cf93b049b` |
| 2,097,152-byte payload, backing file, and download | `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938` |

The Release solution build and all 12 offline test projects passed. The live SMB test validated the reply timestamp, acceptor subkey, and signatures on SESSION_SETUP and TREE_CONNECT with and without an initiator subkey. The focused pinned Go Kerberos adapter comparison also passed. The broader pinned Go server comparison stopped at `TestPortBackendDirectoryNames` on both the baseline and the patched build.

## Reproduction

Provision an isolated Samba AD realm and a disposable user and CIFS service principal as in the [Linux fixture setup](README.md#reproduction). Obtain the user's ticket with `kinit` and verify the CIFS service ticket with `kvno -k`. Start the managed host with `samba-kerberos-auth --keytab "$keytab" --dir "$backing_share" --share share --require-signing`. Set `$endpoint` to the CIFS DNS name and `$port` to the loopback relay port. Put the seed in the share and keep a local copy. Run each native command separately.

```sh
printf 'native SMB seed\n' > seed.txt
python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)) * 8192)' > payload.bin

for command in 'quit' 'get seed.txt seed-read.bin' \
    'put payload.bin roundtrip-long-name.bin' 'get roundtrip-long-name.bin payload-read.bin'; do
    timeout 15s smbclient "//$endpoint/share" -I 127.0.0.1 -p "$port" -s /dev/null \
        -m SMB3_02 --option='client min protocol=SMB3_02' \
        --use-kerberos=required -N --client-protection=sign -c "$command"
done
cmp seed.txt seed-read.bin
cmp payload.bin payload-read.bin
cmp payload.bin "$backing_share/roundtrip-long-name.bin"
```

For the managed live check, set `KERBEROS_TEST_REALM`, `KERBEROS_TEST_KDC`, `KERBEROS_TEST_USERNAME`, `KERBEROS_TEST_PASSWORD`, `KERBEROS_TEST_SERVICE`, and `KERBEROS_TEST_SERVICE_KEYTAB` to the disposable fixture values. Run `dotnet test tests/Smb.Server.Tests -c Release --filter FullyQualifiedName=ServerTests.MutualAuthentication`.
