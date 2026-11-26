# Windows release and SMB interoperability at `151cda4`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) ran the self-contained Release executables and the native SMB workflows. Both guests ran Server Core x64. The managed SMB host and client came from `151cda444abda6c1d6c9f057146ff34ee5586d97`. The Go host was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and the Go client was go-smb2 v1.1.0 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, both built with Go 1.26.0. Managed builds used .NET SDK 10.0.114 and the .NET 10.0.14 `win-x64` runtime (CoreCLR 10.0.1426.52326). [Console and SMB header excerpts](windows-release-151cda4.txt) · [Source pins](../upstream-baseline.md#source-integrity)

## Offline Release executables

All twelve executables and the cryptography rerun with `DOTNET_EnableHWIntrinsic=0` exited zero on both guests. The binaries ran from a read-only ISO with the guest temp directory as working directory.

The first 2022 run passed the other eleven suites and the crypto rerun. The host logging test invoked `dotnet` for its child process and failed to start it on the guest. Test commit `131a94e` uses the adjacent `Smb.Host` executable when present and preserves the framework-dependent DLL launch when the executable is absent or a `DOTNET_HOST_PATH` is supplied. The host test was republished with that change, and both complete offline runs passed. The revised suite also passed on Linux with and without an apphost. [Logging test launcher](../../tests/Smb.Host.Tests/Logging.cs)

## Standalone clients to the native Windows shares

Both Windows guests served a temporary NTFS share to the pinned Go and managed clients. Each client ran inside the guest, authenticated to Windows using a dedicated local account, and required signing. The loopback observer recorded SMB header metadata on the way to Windows TCP 445. All eight sessions negotiated unencrypted SMB 3.1.1 and completed signed TREE_CONNECT, TREE_DISCONNECT and LOGOFF. Each client and observer exited zero.

- Both clients created and wrote a 4,096-byte file, flushed and closed it, reopened it for readback, verified the bytes and SHA-256, and deleted it over SMB. The signed SET_INFO succeeded and the file was absent from the share on disk.
- The larger I/O probe verified the positional patch across 1 MiB, the UTF-8 append, EOF and post-close errors. The final 1,048,603-byte NTFS file had SHA-256 `bfa84619a91a6b5ba0c16f48d76a5d9b4426739e530c4dec90d279d8006247d9`. Both same-handle copy methods completed 20-byte copies and produced the expected 40 bytes on disk.
- The seek and sync probe verified successful open-handle operations and `STATUS_FILE_CLOSED` for closed end-relative seek and sync. All temporary files were removed and both shares were empty before teardown. [Earlier equivalent boundary and seek cases](windows-release-37296c0.md#signed-file-io-on-the-native-windows-server)

Every post-setup request and reply was signed, including the expected file errors. On each guest the I/O probe observed 46 requests and 46 replies for Go and 41 of each for C#. The reopen readback used Go's `io.ReadAll` and .NET's `Stream.CopyToAsync`. The Go probe recorded six more READ exchanges and the managed probe one more QUERY_INFO. Each seek and sync probe had nine signed requests and nine signed replies.

## Microsoft redirector to the project hosts and Samba

Both project hosts ran the NTLM sample with their default SMB 3.0.2 ceiling, signing enabled and optional encryption. The redirector's existing signing requirement was off on 2022 and on for 2025. The SMB1 client feature was disabled on both.

| Target | Server 2022 redirector | Server 2025 redirector | Last completed stage |
| --- | --- | --- | --- |
| Pinned Go host, fresh and Samba-primed addresses | Windows error 121 | Windows error 64 | TCP connect and initial multi-protocol NEGOTIATE request |
| Managed host, fresh and Samba-primed addresses | Windows error 121 | Windows error 64 | TCP connect and initial multi-protocol NEGOTIATE request |
| Samba 4.22.10 with mandatory signing, three addresses per guest | Passed | Passed | Signed NTLM session, tree connect, seed read, write, flush, reopen, hash, delete and unmap |

The redirectors sent an SMB1-format `SMB_COM_NEGOTIATE` request to both project hosts. In all eight project-host runs it went unanswered, and the redirectors stopped before SESSION_SETUP. Both backends retained only their seed. The independent loopback direct SMB2 NEGOTIATE check passed all 18 exchanges, including six matched Go and C# pairs and six C# required-signing controls. It covered negotiation alone. Signed Windows redirector file service on the project hosts remains open. Explorer was unavailable on these Server Core guests. [Prior redirector evidence](windows-native.md) · [Direct SMB2 control](windows-direct-negotiate.md)

Samba returned wildcard dialect `0x02ff`, then selected SMB 3.0.2 and completed signed, unencrypted NTLM sessions. The six runs confirmed signed successful CREATE, WRITE, FLUSH, READ, CLOSE and SET_INFO replies and matching signed requests. Each read its 256-byte seed, wrote and reopened a 4,096-byte file, verified the bytes, deleted it and unmapped the share. Both the standalone and Samba 4,096-byte readbacks had SHA-256 `6fe3b5331d93304b81d4b38edb40abd560ae241e63e692acb4eeb6f83d98662c`. The Samba shares retained only their seeds.

## Environment and reproduction

Use independent qcow2 overlays with restricted QEMU user networking, private loopback SSH forwards and explicit guest TCP 445 forwards. For 2022 the run used the standalone November 21 fallback disk at `/mnt/storage/containers/vsmb-standalone/root-fZoFeDd1/system.qcow2`. For 2025 it used an independent copy of the runbook disk and private firmware variables. The first 2025 SSH readiness check timed out and the retry booted a fresh overlay. Both guests kept their existing authentication, signing and dialect policies. The temporary local accounts and shares were removed after the probes, and the overlays were discarded. [VM runbook](/mnt/storage/VM.md)

Publish the test executables and run them from the ISO as described in the earlier Windows candidate report. For the redirector, use the in-tree PowerShell file workflow and the existing five-address routing plan. The Samba control used Alpine's pinned `samba-server` and `samba-common-tools` 4.22.10-r0 packages, the SMB 3.0.2 ceiling, mandatory signing and multichannel disabled. Run the Samba workflow on all three control addresses before switching two of them to the project hosts. [Offline publish and run](windows-release-37296c0.md#release-executables) · [Address routing](windows-native.md#reproduce-the-recheck) · [Redirector probe](windows-native-probe.ps1)
