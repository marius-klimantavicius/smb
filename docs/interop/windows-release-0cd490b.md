# Windows SMB release and interoperability at `0cd490b`

Windows Server 2022 Datacenter Evaluation (20348.587) and Server 2025 Standard Evaluation (26100.32230) each passed all nine SMB Release executables and the cryptography rerun with `DOTNET_EnableHWIntrinsic=0`. The managed build was `0cd490bb47b7e583ce56349e00501523975775e9`, published self-contained with .NET SDK 10.0.114 and the .NET 10.0.14 `win-x64` runtime. The executables ran from a read-only ISO with a writable guest temp directory. [Console and SMB header excerpts](windows-release-0cd490b.txt) · [Offline staging procedure](windows-release-37296c0.md#release-executables)

## Standalone clients to the native Windows shares

The managed client and pinned go-smb2 v1.1.0 (`82da9adcf15307deb147fbe4a0732d0e0b657e2c`, built with Go 1.26.0) each ran the file I/O and seek/sync probes against a temporary native NTFS share on each guest. Both clients required signing and authenticated by NTLM with a temporary local account. All eight sessions negotiated unencrypted SMB 3.1.1 (`0x0311`, server security mode `0x0001`). The unsigned `SESSION_SETUP` challenge returned `0xC0000016`, and signed `SESSION_SETUP`, `TREE_CONNECT`, `TREE_DISCONNECT`, and `LOGOFF` succeeded (`0x00000000`). Each client and loopback observer exited zero. [Go source pin](../upstream-baseline.md#source-integrity) · [Probe workflow](windows-release-151cda4.md#standalone-clients-to-the-native-windows-shares)

| Check | Result on both guests for both clients |
| --- | --- |
| Create, write, flush and reopen | Verified all 4,096 bytes. SHA-256 `6fe3b5331d93304b81d4b38edb40abd560ae241e63e692acb4eeb6f83d98662c`. Signed `SET_INFO` deleted the file. |
| Boundary I/O | Wrote 1,048,601 bytes, patched four bytes across the 1 MiB boundary without moving the position, appended two UTF-8 bytes, and verified the readback. The 1,048,603-byte NTFS file had SHA-256 `bfa84619a91a6b5ba0c16f48d76a5d9b4426739e530c4dec90d279d8006247d9`. |
| EOF and closed I/O | `READ` returned `STATUS_END_OF_FILE` (`0xC0000011`) at EOF. Post-close `READ` and `WRITE` returned `STATUS_FILE_CLOSED` (`0xC0000128`). |
| Seek and sync | Open end-relative seek returned 10 for a 12-byte file, and `FLUSH` succeeded. After close, end-relative seek (`QUERY_INFO`) and `FLUSH` returned `STATUS_FILE_CLOSED`. |
| Same-handle copy | Resume-key and COPYCHUNK IOCTLs succeeded. Each copy method reported 20 bytes and produced a 40-byte file with SHA-256 `73033217a6c66c5b5991e085de141fafa226518254bbbc43353c1913a68d6545`. |

Every post-setup request and reply carried the signed flag, including the expected file errors. Per guest, the I/O probe observed 46 requests and 46 replies for Go and 41 of each for the managed client. Each seek/sync probe observed nine of each. The NTFS share was empty before teardown, and the temporary share, local account, directory and staged archive were removed.

## Microsoft redirector to the project hosts and Samba

Both project hosts used the default NTLM sample with an SMB 3.0.2 ceiling, signing enabled and optional encryption. The Go host was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, built with Go 1.26.0. The SMB1 client feature was disabled on both guests. The existing redirector signing requirement was off on Server 2022 and on for Server 2025. [Source integrity](../upstream-baseline.md#source-integrity) · [Redirector workflow and address routing](windows-native.md#reproduce-the-recheck)

| Target | Server 2022 | Server 2025 | Last completed stage |
| --- | --- | --- | --- |
| Pinned Go host, fresh and Samba-primed addresses | Windows error 121 | Windows error 64 | TCP connected and the redirector sent its initial multi-protocol negotiate. |
| Managed host, fresh and Samba-primed addresses | Windows error 121 | Windows error 64 | TCP connected and the redirector sent its initial multi-protocol negotiate. |
| Samba 4.22.10 with mandatory signing, three addresses per guest | Passed | Passed | Signed NTLM session, tree connect, seed read, write, flush, reopen, readback, delete and unmap. |

All eight project-host attempts sent an SMB1-format `SMB_COM_NEGOTIATE` offering `NT LM 0.12`, `SMB 2.002` and `SMB 2.???`. Neither host returned a negotiate response or an SMB status. Every attempt stopped before `SESSION_SETUP`, and `net.exe use` exited 2. The shares retained only their seeds. Native signed file service on both project hosts remains open. The separate loopback direct SMB2 check passed all 18 NEGOTIATE exchanges, including six matched Go and managed pairs and six managed required-signing controls. [Direct SMB2 probe](windows-direct-negotiate.md)

Samba returned wildcard dialect `0x02FF` and then SMB 3.0.2 (`0x0302`), both with status `0x00000000` and security mode `0x0003`. The NTLM challenge returned `0xC0000016`. The signed session setup, tree connect, create, write, flush, read, close and delete replies returned `0x00000000`. All six workflows verified the 256-byte seed, then verified all 4,096 bytes after reopening the test file. The readback SHA-256 was `6fe3b5331d93304b81d4b38edb40abd560ae241e63e692acb4eeb6f83d98662c`. Each test file was deleted, each mapping was removed, and the Samba shares retained only their seeds before teardown. [PowerShell probe](windows-native-probe.ps1)

## Environment and cleanup

The Server 2022 overlay used the standalone November 21 fallback disk at `/mnt/storage/containers/vsmb-standalone/root-fZoFeDd1/system.qcow2`. Server 2025 used the runbook disk and a private copy of its firmware variables. Both cold backing disks were opened through private qcow2 overlays. Each guest used restricted IPv4 QEMU user networking and its own loopback SSH forward. The TCP 445 fixture routes ran inside each guest's virtual network and reached independently started loopback backends. Both guests shut down cleanly, the overlays and firmware copy were deleted, and both SSH forwards closed. All fixture servers were stopped and their share directories were removed after checking the seeds. [VM runbook](/mnt/storage/VM.md)

The runner's raw policy comparison flagged different PowerShell progress records and exited 1 on both guests. Comparing the captured `Get-SmbClientConfiguration`, `Get-SmbServerConfiguration` and SMB1 feature JSON values verified that the before and after settings matched on each guest. The individual Release and SMB probe exits are recorded separately. [Validated results](windows-release-0cd490b.txt)
