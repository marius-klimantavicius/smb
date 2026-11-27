# Phase 5 Linux kernel CIFS verification

## Populated and post-delete directory listings

The diskless Linux `6.8.0-138-generic` guest compared managed `20ea2e5` and `7a426a3` with Samba 4.19.5 over signed and sealed SMB 3.0.2. With `iocharset=utf8`, the guest created `renamed.bin` and `雪.txt`, compared the literal `ls` output byte for byte, deleted both files, and required empty output. Each listing had to exit 0 independently.

| Managed build | Protection | Managed populated listing | Managed post-delete listing | Samba populated and post-delete listings | Gate exit |
| --- | --- | --- | --- | --- | --- |
| `20ea2e5` | Signed | Exit 2, no names | Exit 2, no output | Both exit 0 with `renamed.bin` and `雪.txt`, then empty | 1 |
| `20ea2e5` | Sealed | Exit 2, no names | Exit 2, no output | Both exit 0 with `renamed.bin` and `雪.txt`, then empty | 1 |
| `7a426a3` | Signed | Exit 0 with exactly `renamed.bin` and `雪.txt` | Exit 0, empty | Both exit 0 with `renamed.bin` and `雪.txt`, then empty | 0 |
| `7a426a3` | Sealed | Exit 0 with exactly `renamed.bin` and `雪.txt` | Exit 0, empty | Both exit 0 with `renamed.bin` and `雪.txt`, then empty | 0 |

On the signed managed connection, Linux first tried `FileIdFullDirectoryInformation` (`0x26`, message 137). After `STATUS_NOT_SUPPORTED`, it switched to `FileFullDirectoryInformation` (`0x02`). At `20ea2e5` the server also rejected class `0x02` for both listings, and GNU `ls` reported `Operation not supported`. At `7a426a3` the class `0x02` populated request (message 140) returned `STATUS_SUCCESS`, its continuation (141) returned `STATUS_NO_MORE_FILES`, and the post-delete request (151) returned `STATUS_NO_MORE_FILES`. Samba used class `0x26` and returned a successful page followed by `STATUS_NO_MORE_FILES` for each listing. Both sealed connections negotiated session flags `0x0004` and exchanged encrypted transforms in both directions. [Linux CIFS class selection](https://github.com/torvalds/linux/blob/v6.8/fs/smb/client/readdir.c#L360-L388) · [FileFullDirectoryInformation layout](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/e8d926d1-3a22-4654-be9c-58317a85540b)

The guest uses GNU `ls -1AN` to preserve UTF-8 bytes and report directory read errors. A fault injection that returned exit 2 with empty stdout failed the post-delete check. The focused Release `Smb.Server.Tests` and `Smb.Wire.Tests` suites passed. Both passing guests unmounted the shares and unloaded CIFS, and the runners verified empty backing shares and closed fixture listeners.

```sh
docs/interop/Linux/run-kernel-cifs.sh 7a426a3 smb-ad-client-fixture:ubuntu24 --matched-signing --kernel-only --require-managed-pass
docs/interop/Linux/run-kernel-cifs.sh 7a426a3 smb-ad-client-fixture:ubuntu24 --encrypted --kernel-only --require-managed-pass
```

## File service at `20ea2e5`

On 2026-11-27 both strict SMB 3.0.2 kernel CIFS gates exited 0 against managed `20ea2e55c12e4d2e0f0f585cb45fc6085e874791` after the credit, directory, and byte-range-lock changes. The diskless KVM guest used Linux `6.8.0-138-generic`, CIFS 2.47, and `mount.cifs` 7.0. The runners used fresh fixture shares, Samba 4.19.5, and pinned Go `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. [Console and wire excerpts](file-service-20ea2e5.txt)

| Profile | Managed and Samba | Pinned Go |
| --- | --- | --- |
| Signed (`sec=ntlmsspi`) | Rejected the wrong password with `STATUS_LOGON_FAILURE` and errno 13. Mounted with the valid password and completed create, write, FLUSH, byte comparison, stat, rename, removal, and unmount. The checker verified signed file commands and successful signed replies. | Both passwords stopped at the wrapped Type 2 challenge with errno 22 and mount helper exit 32. |
| Sealed (`sec=ntlmsspi,seal`) | Same password and file workflow results. Successful sessions set encryption flag `0x0004` and exchanged encrypted transforms in both directions. | Same result as signed. |

The four successful transfers each read back 2,097,152 bytes with SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. Both guests reported an empty listing and the runner independently verified all six backing shares were empty. The final signed managed `QUERY_DIRECTORY` reply changed from `STATUS_NO_MORE_FILES` (`0x80000006`) at `d30ad1b` to `STATUS_NOT_SUPPORTED` (`0xc00000bb`). The BusyBox listing check accepted the empty output. CIFS logged that it disabled server inode numbers on the managed mount in both profiles. [Populated and post-delete comparison](#populated-and-post-delete-directory-listings) · [Earlier signed trace](kernel-cifs-d30ad1b.txt)

Both guests unmounted the shares, unloaded CIFS, and powered down. The runner removed both Samba containers and temporary fixtures and closed all six loopback listeners after each run. The host had no CIFS or SMB3 module, filesystem registration, or mount before or after the runs.

```sh
docs/interop/Linux/run-kernel-cifs.sh 20ea2e5 smb-ad-client-fixture:ubuntu24 --matched-signing --kernel-only --require-managed-pass
docs/interop/Linux/run-kernel-cifs.sh 20ea2e5 smb-ad-client-fixture:ubuntu24 --encrypted --kernel-only --require-managed-pass
```

The existing userspace checker also exited 0 at the same revision. [Six userspace profile results](managed-file-operations.md#rerun-at-20ea2e5)

## File service at `d30ad1b`

The 2026-11-27 diskless KVM replay tested managed `d30ad1bbc0bb7ee39a72626a58108a6e07f1cd9d`, Samba 4.19.5, and pinned Go `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. The Linux kernel `6.8.0-138-generic` guest used CIFS 2.47, `mount.cifs` 7.0, SMB 3.0.2, and `sec=ntlmsspi`. The encrypted profile added `seal` and required session encryption. [Guest serial logs and SMB headers](kernel-cifs-d30ad1b.txt)

| Profile | Managed and Samba | Pinned Go |
| --- | --- | --- |
| Signed | Rejected the wrong password. Mounted with the correct password and completed create, write, flush, byte-for-byte readback, stat, rename, removal, empty listing, and unmount. The observer recorded signed file commands and replies. | Both mount attempts stopped at the wrapped Type 2 challenge with errno 22. |
| Encrypted | Repeated every stage. The successful sessions returned flag `0x0004`, and the observer recorded transforms in both directions. | Both mount attempts stopped at the wrapped Type 2 challenge with errno 22. |

All four successful file workflows read back 2,097,152 bytes with SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. All six backing directories were empty after the runs. The guests unmounted their shares, unloaded CIFS and powered down. The host kept CIFS unloaded, and the runner removed the disposable containers, listeners, and fixture files.

At `d74ed94`, the metadata fixes let the managed signed mount complete, but Linux refused to create `probe.bin` with `ENAMETOOLONG`. `FileFsAttributeInformation` used the six-byte UTF-16LE length of the `SMB` filesystem label as the maximum filename component length. The managed response now reports a 255-character limit and stores the label byte count in its own field. The standalone server suite passed, and the Go overlay checked the managed value of 255 and the pinned server value of 6. [Filesystem attribute response](../../../src/Smb.Server/ServerCommands.cs) · [Go comparison](../../../tests/Smb.Server.Tests/Reference/directory_pages_test.go)

```sh
# Exit 1 after the managed mount succeeds and the file workflow encounters ENAMETOOLONG.
docs/interop/Linux/run-kernel-cifs.sh d74ed94 smb-ad-client-fixture:ubuntu24 --matched-signing --kernel-only --require-managed-pass

# Both profiles exit 0.
docs/interop/Linux/run-kernel-cifs.sh d30ad1b smb-ad-client-fixture:ubuntu24 --matched-signing --kernel-only --require-managed-pass
docs/interop/Linux/run-kernel-cifs.sh d30ad1b smb-ad-client-fixture:ubuntu24 --encrypted --kernel-only --require-managed-pass
```

## After the raw NTLM challenge fix

On 2026-11-27 the diskless KVM guest tested managed `edf04acc2d908de30751157234e025c9c59f1633`, pinned Go `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, and Samba 4.19.5. It used Linux `6.8.0-138-generic`, CIFS 2.47, `mount.cifs` 7.0, and SMB 3.0.2 with client-required signing. The encrypted profile also used `seal` and required session encryption at each server. [Guest serial logs and SMB headers](kernel-cifs-edf04ac.txt)

| Target | Signed | Encrypted |
| --- | --- | --- |
| Samba | Rejected the wrong password. Created, wrote, flushed, read back, checked the size, renamed, and removed a 2 MiB file. Listed the empty share and unmounted. | Repeated every stage with session encryption and two-way encrypted transforms. |
| Managed | Rejected the wrong password and completed signed SESSION_SETUP and TREE_CONNECT with the valid password. The mount failed with errno 5 while opening the root inode. | Rejected the wrong password and completed SESSION_SETUP with encryption required. The mount failed with errno 5 when SMB negotiate revalidation reported a security settings mismatch. |
| Pinned Go | Both attempts stopped at the wrapped Type 2 challenge with errno 22. | Same result with encryption advertised. |

The managed host now returns a raw NTLMSSP challenge. Both Samba and managed reached AUTHENTICATE and returned `STATUS_LOGON_FAILURE` for the wrong password in both profiles. In the signed run the managed compound `QUERY_INFO` response encoded its output offset from the start of the compound message. The kernel used that offset from the `QUERY_INFO` header and reported a calculated length of 316 bytes for a 160-byte command. In the encrypted run the managed response to `FSCTL_VALIDATE_NEGOTIATE_INFO` reported capability `0x04`, while the server had negotiated `0x44`. The guest reported revalidation failures for both `IPC$` and `share` after exchanging encrypted transforms.

Both Samba readbacks matched SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. All six backing directories were empty after the probes. Both guests unloaded CIFS and powered down. The host kept CIFS unloaded and the runner removed the temporary files, containers, and listeners.

```sh
docs/interop/Linux/run-kernel-cifs.sh edf04ac smb-ad-client-fixture:ubuntu24 --matched-signing --kernel-only --require-managed-pass
docs/interop/Linux/run-kernel-cifs.sh edf04ac smb-ad-client-fixture:ubuntu24 --encrypted --kernel-only --require-managed-pass
```

Both runs exit 1 at `RESULT CSharp mount-failed`. `--require-managed-pass` requires the full managed file workflow and enforces the existing Samba and pinned Go controls.

## Matched protection at `bc01904`

The 2026-11-26 diskless KVM rerun tested current main `bc019045ffb8463a14fbfa463bc6878396ba8a7d`, pinned Go `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, and Samba 4.19.5. Both runs used Linux `6.8.0-138-generic`, CIFS 2.47, `mount.cifs` 7.0, SMB 3.0.2, the same NTLMv2 fixture credentials, and a fresh writable share per target. [Guest serial logs and SMB headers](kernel-cifs-bc01904.txt)

| Stage | Signed | Encrypted |
| --- | --- | --- |
| NEGOTIATE | All three negotiated SMB 3.0.2 and advertised signing enabled (`0x0001`). The guest required signing. | The same signing settings applied. All three also advertised encryption capability (`0x40`), the hosts required session encryption, and the guest used `seal`. |
| Samba SESSION_SETUP | The raw Type 2 challenge reached NTLMSSP AUTHENTICATE. The wrong password returned `STATUS_LOGON_FAILURE` and errno 13. The correct password completed signed session setup. | The same password checks passed. The successful session set `SMB2_SESSION_FLAG_ENCRYPT_DATA` (`0x0004`). |
| Samba file service | Signed TREE_CONNECT, create/write, FLUSH, byte-for-byte readback, stat, rename, delete, empty listing, and unmount passed. | The same stages passed. The observer saw encrypted transforms in both directions. |
| Go and C# SESSION_SETUP | Both returned `STATUS_MORE_PROCESSING_REQUIRED` with a SPNEGO-wrapped Type 2 challenge in response to the kernel's raw Type 1. Both attempts on each host exited 32 with errno 22 before NTLMSSP AUTHENTICATE. | The same failure occurred with both passwords on both hosts. |

The kernel logged `blob signature incorrect` on Go and C# in both profiles. The observer reported identical NEGOTIATE and SESSION_SETUP fields for the two hosts through the failure. Their password validation, TREE_CONNECT, and file stages remain unverified by this kernel client. The rerun exposed no managed-only regression. The Samba readback in both profiles matched 2,097,152 bytes and SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. Both guests powered down, all backends were empty, and the fixture listeners, container, and temporary files were removed.

```sh
docs/interop/Linux/run-kernel-cifs.sh bc01904 smb-ad-client-fixture:ubuntu24 --matched-signing --kernel-only
docs/interop/Linux/run-kernel-cifs.sh bc01904 smb-ad-client-fixture:ubuntu24 --encrypted --kernel-only
```

The named profiles set the disposable Samba control to signing enabled and match the project hosts' session encryption policy. The checker verifies the advertised policy, the Samba file workflow, and the exact challenge and kernel error for each failed mount. A zero exit confirms the recorded outcomes, including the known mount failures. [Guest runner](run-kernel-cifs.sh) · [Result checker](check-kernel-cifs.py)

## Earlier runs

On 2026-11-25, the Linux kernel CIFS client in a disposable KVM guest completed authenticated, signed SMB 3.0.2 create, write, read, hash, and delete against Samba. The same mount against each repository host stopped at the first NTLM challenge. [Guest serial log and SMB headers](kernel-cifs.txt)

The signed run at managed `7f93d70` reproduced both project hosts’ errno 22 at the NTLM challenge. Samba 4.19.5 returned errno 13 for the wrong password and completed the signed workflow with the valid account, including the 2 MiB readback, rename, delete and unmount. The separate signed `smbclient` tree-connect control passed on all three hosts. All three backing directories were empty after cleanup. Reproduce with `docs/interop/Linux/run-kernel-cifs.sh 7f93d70 smb-ad-client-fixture:ubuntu24 --matched-signing`.

## Versions and settings

The Linux client rerun at `b991f78` reproduced the same mount failure with client-required signing and with encryption. In both profiles the guest returned errno 22 at the wrapped NTLM challenge on both project hosts, before sending its authentication proof. The Samba control rejected the incorrect password and completed create, write, flush, readback, stat, rename, delete and unmount. Its 2 MiB readback in each run had SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. Both guests powered down and the disposable shares and listeners were removed.

```sh
docs/interop/Linux/run-kernel-cifs.sh b991f78 smb-ad-client-fixture:ubuntu24 --matched-signing
docs/interop/Linux/run-kernel-cifs.sh b991f78 smb-ad-client-fixture:ubuntu24 --encrypted
```

| Component | Exact build or settings |
| --- | --- |
| Guest | Ubuntu amd64 kernel `6.8.0-138-generic` from package `6.8.0-138.138`, matching Ubuntu CIFS module `2.47`, BusyBox static `1:1.36.1-6ubuntu3.1`, and `mount.cifs` 7.0 from `cifs-utils` `2:7.0-2ubuntu0.6`. QEMU/KVM 8.2.2, package `1:8.2.2+ds-0ubuntu1.18`, one vCPU, 256 MiB RAM, and a RAM-only initramfs. |
| Kernel client | `mount.cifs //ADDRESS/share /mnt/smb -o credentials=/credentials,port=1445,vers=3.02,sec=ntlmsspi,cache=none,nosharesock,nodfs`. The guest required signing and used the synthetic `WORKGROUP\alice` account with the hosts’ fixture password `secret`. Each target received a separate connection with an incorrect password before the valid-password attempt. |
| Go | `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, Go 1.26.0, `CGO_ENABLED=0`, public `examples/ntlm-auth` with `-addr 127.0.0.1:31145 -dir <temporary Go share>`. Guest `10.0.2.100:1445` via observer `127.0.0.1:31146`. Negotiated SMB 3.0.2 with signing enabled (`0x0001`). |
| C# | `c08a2d4174eb53d868c0497425a6523cf57516d5`, Release build from the Git archive, .NET SDK 10.0.114 and runtime 10.0.14. `Smb.Host.dll ntlm-auth --addr 127.0.0.1:32145 --dir <temporary C# share> --require-signing --dialect 0302`. Guest `10.0.2.101:1445` via observer `127.0.0.1:32146`. Negotiated SMB 3.0.2 with signing required (`0x0003`). |
| Samba control | Standalone `smbd` 4.19.5-Ubuntu, package `2:4.19.5+dfsg-4ubuntu9.8`. Docker image `sha256:c69a9e00d0f2a0bb3258fd2d6900a2a1fd5c92f8e14d38099d87c5b6b4e57a0c`. `security = user`, `ntlm auth = ntlmv2-only`, `map to guest = never`, `server signing = mandatory`, and minimum and maximum protocol `SMB3_02`. Writable `share` restricted to `alice`. Guest `10.0.2.102:1445` via observer `127.0.0.1:33146` and a relay on `127.0.0.1:33145` into the container’s loopback `127.0.0.1:1445`. Advertised signing required (`0x0003`). |
| Userspace control | Samba `smbclient` 4.19.5-Ubuntu, package `2:4.19.5+dfsg-4ubuntu9.8`, using the same account, SMB 3.0.2 only, `--use-kerberos=off`, and `--client-protection=sign`. |

All three shares began empty. The payload repeated the bytes 0 through 255 8,192 times, for 2,097,152 bytes. The guest copied the payload to `probe.bin`, read it through the mounted share with the client cache disabled, compared it byte for byte, hashed the readback, removed the file, and checked that the share was empty.

## Results

| Target | Wrong fixture password | Valid fixture password |
| --- | --- | --- |
| Samba | Raw NTLMSSP challenge and AUTHENTICATE, then `STATUS_LOGON_FAILURE` (`0xc000006d`). The helper exited 32 and reported errno 13. | Raw challenge and AUTHENTICATE, signed session success and TREE_CONNECT, full file workflow, unmount, signed TREE_DISCONNECT and LOGOFF. |
| Pinned Go | SMB 3.0.2 negotiation succeeded. Guest stopped at the SPNEGO-wrapped challenge with errno 22. | Same stage and errno, helper exit 32. |
| C# | SMB 3.0.2 negotiation succeeded. Guest stopped at the SPNEGO-wrapped challenge with errno 22. | Same stage and errno, helper exit 32. |

The Samba readback matched the input SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. The observer recorded signed requests and successful signed replies for TREE_CONNECT, CREATE, WRITE, READ and SET_INFO. The guest confirmed removal and an empty listing. Samba issued an unsigned interim `STATUS_PENDING` on FLUSH followed by a signed success.

For the Go and C# attempts, the kernel sent a raw NTLMSSP NEGOTIATE. Each host responded with `STATUS_MORE_PROCESSING_REQUIRED` (`0xc0000016`) and a SPNEGO-wrapped NTLMSSP CHALLENGE. The guest logged `blob signature incorrect` and `Send error in SessSetup = -22`. The diagnostic refers to the NTLMSSP prefix of the challenge blob. Neither attempt reached NTLMSSP AUTHENTICATE, TREE_CONNECT, or file I/O. The Samba positive run answered the same raw NEGOTIATE with a raw CHALLENGE. [Linux v6.8 challenge decoder](https://github.com/torvalds/linux/blob/v6.8/fs/smb/client/sess.c#L859-L879) · [Go challenge response](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/ntlmssp/server.go#L52-L76) · [C# challenge response](../../../src/Smb.Authentication/NtlmServer.cs#L135-L159)

The userspace control sent a wrapped NTLMSSP NEGOTIATE and completed SESSION_SETUP with the same synthetic credentials on all three targets. All three returned signed TREE_CONNECT success. The command exited zero against Go and Samba. Against C#, it printed `tree connect failed: NT_STATUS_ACCESS_DENIED` and exited 1 after signed success responses for TREE_CONNECT and the subsequent IOCTL. [Userspace control headers](kernel-cifs.txt)

## Reproduction

Run on Ubuntu 24.04 amd64 with read/write access to `/dev/kvm`, Docker access, Go and .NET 10 SDK and runtime. The runner reads the matching installed `linux-modules-6.8.0-138-generic` and `linux-modules-extra-6.8.0-138-generic` files. It uses `qemu-system-x86_64`, static BusyBox, `cpio`, `zstd`, `kmod`, `curl`, Python 3, `iproute2`, OpenBSD netcat and `socat`. The packaged userspace control uses the Ubuntu `smbclient` runtime libraries, including `samba-libs` and `libsmbclient0`. The runner verifies the downloaded packages and the pinned Go module ZIP.

Use the recorded Samba image if available, or build a disposable Ubuntu image with the same Samba package.

```bash
docker build -t kernel-cifs-samba:4.19.5 - <<'DOCKERFILE'
FROM ubuntu@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3
RUN apt-get update && apt-get install -y --no-install-recommends \
    samba=2:4.19.5+dfsg-4ubuntu9.8 python3
DOCKERFILE

set -o pipefail
docs/interop/Linux/run-kernel-cifs.sh \
    c08a2d4174eb53d868c0497425a6523cf57516d5 kernel-cifs-samba:4.19.5 \
    2>&1 | tee /tmp/kernel-cifs.txt
```

QEMU used restricted user networking with three explicit guest forwards to fixture-only loopback ports. Samba ran in a disposable container with `--network none` and an isolated password database. The tested host had CIFS absent from `/proc/modules`, `/proc/filesystems` and `/proc/self/mountinfo` before and after the guest run. The guest unmounted Samba, unloaded CIFS and powered down. The runner verified the three empty backends, stopped the hosts and relays, removed the Samba container and temporary directory, and confirmed the six fixture listeners had closed. [KVM runner](run-kernel-cifs.sh) · [Guest init](kernel-cifs-init.sh) · [QEMU user networking](https://www.qemu.org/docs/master/system/qemu-manpage.html)

The earlier comparisons used Samba with mandatory signing in each profile and share-level encryption in the encrypted profile. Use the runner from `bc01904` to reproduce those historical settings. [Earlier rerun results](release-gates.md)
