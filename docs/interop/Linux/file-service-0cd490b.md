# Native Linux file service at 0cd490b

The 2026-11-26 run compared managed `0cd490bb47b7e583ce56349e00501523975775e9` (.NET SDK 10.0.114, runtime 10.0.14), pinned Go `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` (Go 1.26.0), and standalone Samba 4.19.5-Ubuntu (`2:4.19.5+dfsg-4ubuntu9.8`, image `sha256:c69a9e00d0f2a0bb3258fd2d6900a2a1fd5c92f8e14d38099d87c5b6b4e57a0c`). The userspace tools were the matching Ubuntu `smbclient` package and libsmb2 v6.0.0 (`b9444620ba7f26ed216a663bf2282a9427e36c36`).

The three targets used SMB 3.0.2, isolated writable disk shares, and the fixture's NTLMv2 account. The Go and managed `ntlm-auth` hosts advertised signing enabled and the clients required signing. The guest also exercised the managed host with server-required signing. The `encrypted` host modes required session encryption. Samba required signing and set `smb encrypt = required` on its encrypted share.

All successful client readbacks, backend uploads, and renamed backend files matched the 2,097,152-byte input. The test data consisted of byte values 0 through 255 repeated 8,192 times and had SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`.

## Kernel CIFS

The diskless KVM guest ran Ubuntu kernel `6.8.0-138-generic`, CIFS module 2.47, BusyBox 1.36.1, and `mount.cifs` 7.0. It used `sec=ntlmsspi,cache=none,nosharesock,nodfs` and added `seal` for the encrypted profile.

| Profile | Pinned Go | Managed | Samba control |
| --- | --- | --- | --- |
| Signed | SMB 3.0.2 NEGOTIATE succeeded. The guest sent raw NTLMSSP Type 1 and stopped on the wrapped Type 2 challenge. Both passwords exited 32 with errno 22. | Same, with signing enabled or required. | Wrong password received `STATUS_LOGON_FAILURE` after Type 3 and exited 32 with errno 13. The correct password reached signed TREE_CONNECT. Create, write, FLUSH, readback, stat (2,097,152 bytes), rename, deletion, empty listing, and unmount passed. |
| Encrypted | The guest stopped on the same wrapped Type 2 challenge. Both passwords exited 32 with errno 22. | Same. | The wrong-password control failed at Type 3 with errno 13. With `seal` and the correct password, all file stages and unmount passed. |

On both repository hosts the guest logged `blob signature incorrect` and stopped before NTLMSSP AUTHENTICATE or TREE_CONNECT. On the signed Samba control the observer saw signed requests and successful signed replies for TREE_CONNECT, CREATE, WRITE, FLUSH, READ, QUERY_INFO, and SET_INFO. FLUSH also received an unsigned interim `STATUS_PENDING`. The encrypted control exchanged transforms in both directions. The guest unloaded CIFS and powered down, and the execution host kept CIFS unloaded. [Guest runner](run-kernel-cifs.sh) · [Guest commands](kernel-cifs-init.sh)

### Runner verification at `3f73b46`

The runner reports one outcome per target. A file-service pass requires a rejected wrong password, a successful mount with the correct password, every guest file stage through unmount, and the corresponding signed commands or two-way encrypted traffic on that connection. The runner also accepts the documented Go or C# mount failure when both password attempts stop on the wrapped Type 2 challenge and the kernel reports the matching session-setup error twice. Samba must complete the file workflow. A zero exit means all three outcomes matched these checks and cleanup succeeded. [Result checker](check-kernel-cifs.py)

On 2026-11-26, the diskless guest repeated the matched-signing, managed-required-signing, and encrypted profiles against managed `3f73b46` and the pinned Go and Samba hosts above. Samba completed file service in all three. Both project hosts stopped at the documented challenge in each profile. Replaying the saved matched-signing and encrypted guest and wire logs reproduced those outcomes. Four additional positive controls substituted a complete, target-labelled Samba capture for either project host in each profile. The checker accepted those and rejected all 100 altered transcripts covering wrong-password success, file-stage failures or missing stages, unrelated mount errors, missing or changed per-connection wire evidence, and incomplete guest output.

To replay a runner transcript, save the block between `=== Guest kernel mount probes ===` and `=== Kernel guest SMB headers ===` as `guest.log`. Save the SMB headers that follow as `wire.log`, stopping before the smbclient tree controls. Use `encrypt` for the encrypted profile.

```sh
python3 docs/interop/Linux/check-kernel-cifs.py sign guest.log wire.log
```

## smbclient

| Profile | Pinned Go | Managed | Samba control |
| --- | --- | --- | --- |
| Signed | Tree connection, `put`, `ls`, `rename`, and `del` exited 0. `get` stopped at `getattrib` with `NT_STATUS_INVALID_NETWORK_RESPONSE` (exit 1) before READ, leaving a zero-byte download. `allinfo` printed `NT_STATUS_INVALID_PARAMETER` for the alternate-name query and exited 0. | Same. The separate server-required signing tree control also exited 0. | Tree connection, `put`, hash-matched `get`, `allinfo`, `ls`, `rename`, and `del` exited 0. |
| Encrypted | Signed SESSION_SETUP success with flag `0x0004`, then two encrypted transforms in each direction. The client reported `tree connect failed: NT_STATUS_ACCESS_DENIED` (exit 1) for each command. The backend stayed empty. | Same. | Tree connection and all file commands passed over encrypted exchanges. Readback and backend hashes matched. |

The signed `get` preflight sent a 41-byte QUERY_INFO body for file class 18. Both repository hosts returned signed success with a 92-byte SMB2 response body, including the eight-byte QUERY_INFO prefix. Samba's response body was 124 bytes for the same filename and the client progressed to READ. The signed `put` used CREATE, WRITE, and CLOSE. The guest and libsmb2 exercised explicit FLUSH.

## libsmb2

Each operation used its own session. `put-flush` used one handle for create, write, FLUSH, and close. `fstat` used an open handle, while path `stat` sent a related CREATE/QUERY_INFO/CLOSE compound. The rename and unlink probes used the library's native compound operations.

| Profile | Pinned Go | Managed | Samba control |
| --- | --- | --- | --- |
| Signed | TREE_CONNECT, create/write/FLUSH/close, and hash-matched readback passed. Handle `fstat` returned `EINVAL`. Path stat, rename, and unlink returned an error-body parse failure (exit 1). The original file and hash remained on disk. | TREE_CONNECT, create/write/FLUSH/close, and hash-matched readback passed. Handle `fstat` returned `EINVAL`, and path stat timed out after 12 seconds (exit 124). Rename and unlink passed and left the share empty. | All stages passed, both stat variants reported 2,097,152 bytes, and unlink left the share empty. |
| Encrypted | TREE_CONNECT, create/write/FLUSH/close, and hash-matched readback passed. Handle `fstat` returned `EINVAL`. Stat, rename, and unlink of the absent destination reported `Failed to decrypyt pdu` (exit 1). Unlink of the existing original file passed and left the share empty. | TREE_CONNECT, create/write/FLUSH/close, and hash-matched readback passed. Handle `fstat` returned `EINVAL`, and path stat reported the same decryption diagnostic (exit 1). Rename and unlink passed and left the share empty. | All stages passed, both stat variants reported 2,097,152 bytes, and unlink left the share empty. |

All three hosts returned signed success for signed FLUSH requests. Samba also sent an unsigned interim `STATUS_PENDING`. The encrypted project-host uploads and downloads each used 36 transforms in each direction. The wire observer recorded encrypted transform headers. Encrypted errors in the table are the client's diagnostics.

The signed handle query sent a 40-byte QUERY_INFO body with StructureSize 41 and file class 18. Both repository hosts returned `STATUS_INVALID_PARAMETER` for that request. The signed path query used the same body between CREATE and CLOSE, with message IDs 4, 5, and 6.

| Host | Existing path CREATE / QUERY_INFO / CLOSE | Missing path CREATE / QUERY_INFO / CLOSE | Missing path result |
| --- | --- | --- | --- |
| Pinned Go | `ACCESS_DENIED` / `ACCESS_DENIED` / `ACCESS_DENIED`, all header-only | Same | Error-body parse failure (expected size 9, got 8), exit 1 |
| Managed | `SUCCESS` / `INVALID_PARAMETER` / `INVALID_PARAMETER`, final CLOSE header-only | `OBJECT_NAME_NOT_FOUND` for all three, final two header-only | Error-body parse failure (expected size 9, got 8), exit 1 |
| Samba | `SUCCESS` / `SUCCESS` / `SUCCESS` | `OBJECT_NAME_NOT_FOUND` for all three with error bodies | `ENOENT`, exit 1 |

Go also returned header-only `ACCESS_DENIED` for every signed libsmb2 rename and unlink compound element. Managed and Samba returned success for every element of signed rename and unlink. Encrypted missing-path stat produced `Failed to decrypyt pdu` on both repository hosts and `ENOENT` on Samba.

At the later managed revision `c2d7d7d`, signed path stat returned immediately for an existing file and a missing file. libsmb2 still rejected the compound response in both cases. [Follow-up wire results](release-gates.md#signed-compound-stat-after-the-request-parser-fix)

## Reproduction and cleanup

Run the guest from the existing Linux fixture, once per profile. [Dependencies and Samba image](kernel-cifs.md#reproduction)

```sh
docs/interop/Linux/run-kernel-cifs.sh 0cd490b smb-ad-client-fixture:ubuntu24 --matched-signing
docs/interop/Linux/run-kernel-cifs.sh 0cd490b smb-ad-client-fixture:ubuntu24
docs/interop/Linux/run-kernel-cifs.sh 0cd490b smb-ad-client-fixture:ubuntu24 --encrypted
```

For userspace, set `port` to the fixture-only loopback observer port for each target. Build the wrapper with libsmb2 v6.0.0 and use the documented NTLM credential file and payload. Run commands individually to retain their exit statuses. In the encrypted profile, set `protection=encrypt` and append `&seal` to `options`. [Host and client setup](README.md#reproduction) · [Transfer wrapper](libsmb2-client.c) · [Observer](observe.py)

```sh
protection=sign
options='sec=ntlmssp&vers=3.02&sign&timeout=5'
url="smb://WORKGROUP;alice@127.0.0.1:$port/share"

for command in 'quit' 'put payload.bin cli.bin' 'get cli.bin cli-read.bin' \
    'allinfo cli.bin' 'ls cli.bin' 'rename cli.bin cli-renamed.bin' 'del cli-renamed.bin'; do
    timeout 12s smbclient //127.0.0.1/share -p "$port" -s /dev/null -A "$credentials" \
        --use-kerberos=off --client-protection="$protection" -m SMB3_02 \
        --option='client min protocol=SMB3_02' -c "$command"
done

timeout 12s libsmb2-client put-flush "$url/lib.bin?$options" <payload.bin
timeout 12s libsmb2-client get "$url/lib.bin?$options" >lib-read.bin
sha256sum payload.bin cli-read.bin lib-read.bin
timeout 12s libsmb2-client fstat "$url/lib.bin?$options"
timeout 12s libsmb2-client stat "$url/lib.bin?$options"
timeout 12s libsmb2-client stat "$url/missing.bin?$options"
timeout 12s libsmb2-client rename "$url/lib.bin?$options" lib-renamed.bin
timeout 12s libsmb2-client unlink "$url/lib-renamed.bin?$options"
```

The userspace driver checked hashes on disk after uploads and renames and checked namespace contents after deletion. Teardown stopped the hosts, closed the loopback observers, and removed the Samba control containers and temporary shares, including the signed Go libsmb2 file left by the failed SMB unlink. The guest runner verified empty backends, removed its containers and fixture directories, and checked that its loopback listeners had closed. The guest's Samba relay and observer now use host ports 30145 and 30146, below the execution host's ephemeral port range.
