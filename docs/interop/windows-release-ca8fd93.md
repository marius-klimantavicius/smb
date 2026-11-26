# Windows SMB verification at `ca8fd93`

On 2026-11-26, integrated `main` at `ca8fd937f0410c0355223f5fbc955599ad487e0b` passed all nine SMB Release executables, the software-only cryptography rerun, and the signed managed-client workflow against the native Windows SMB server on both private overlays. The guests were Windows Server 2022 Datacenter Evaluation 20348.587 and Windows Server 2025 Standard Evaluation 26100.32230, both Server Core x64.

## Native Windows SMB server

The managed client used a temporary local NTLM account and required signing. Both servers selected SMB 3.1.1 (`0x0311`) with security mode `0x0001`. The sessions were authenticated and unencrypted. A loopback observer recorded the same SMB command counts and statuses on both builds. The final SESSION_SETUP reply and all 107 subsequent requests and 107 replies per guest carried the signed flag, including IPC$ and disk tree teardown and LOGOFF.

| Public API workflow | Observation on each guest |
| --- | --- |
| `ListShareNamesAsync` | Returned all 65 names registered for the fixture and the three built-in shares `ADMIN$`, `C$`, and `IPC$`. `Get-SmbShare` confirmed the fixture names. The signed BIND reply carried 68 bytes. The enumeration IOCTL returned `STATUS_BUFFER_OVERFLOW` (`0x80000005`) with 1,024 bytes of a 4,280-byte RPC fragment. The next three pipe reads returned 3,256, 4,280, and 108 bytes. |
| `WriteFileAsync` and `ReadFileAsync` | Round-tripped 65,537 bytes through `whole-résumé-😀.bin`. An exclusive local NTFS reopen verified every byte and EOF. SHA-256 was `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. |
| `SetTimesUnixNanosecondsAsync`, `ChmodAsync`, and `TruncateAsync` | SMB stat and NTFS both returned the modification time `1704164645123456700` for input `1704164645123456789`. NTFS confirmed the read-only attribute was set and cleared. SMB stat and NTFS agreed on the final length of 4,097 bytes, and the retained bytes matched the original prefix. |
| `ReadDirectoryAsync`, `ReadDirectoryNamesAsync`, and `GlobAsync` | The sorted SMB listing matched the six names on NTFS, including `résumé.txt`, `日本語.txt`, and `😀.txt`. The glob returned all four `.txt` files. A handle returned two names before CLOSE and its four buffered entries after CLOSE. A separate handle read through EOF and reported that cached EOF after CLOSE. |
| `RemoveAllAsync`, `RemoveAsync`, `UnmountAsync`, and `LogoffAsync` | All completed successfully. The share directory was empty before fixture teardown. The client and observer both exited zero. |

The live SRVSVC run exercised the overflow and continuation path. The Release client suite also passed the scripted case for a complete successful IOCTL output above the 4,280-byte continuation window. [Client test](../../tests/Smb.Client.Tests/ResponseBufferTests.cs)

## Release executables

The candidate source was exported with `git archive` and published with .NET SDK 10.0.114 as self-contained `win-x64` Release executables on a read-only ISO. Both overlays used the same ISO and .NET 10.0.14 runtime (CoreCLR 10.0.1426.52326). The test runner used a writable temporary working directory. `DOTNET_HOST_PATH` pointed to the full Windows runtime on the ISO for the host suite's child-process checks. [Offline suite procedure](windows-release-37296c0.md#release-executables)

| Executable | Server 2022 exit | Server 2025 exit |
| --- | --- | --- |
| `Smb.Authentication.Tests` | 0 | 0 |
| `Smb.Client.Consumer.Tests` | 0 | 0 |
| `Smb.Client.Tests` | 0 | 0 |
| `Smb.Cryptography.Tests` | 0 | 0 |
| `Smb.Host.Tests` | 0 | 0 |
| `Smb.Server.Tests` | 0 | 0 |
| `Smb.Server.Vfs.Tests` | 0 | 0 |
| `Smb.Transport.Tests` | 0 | 0 |
| `Smb.Wire.Tests` | 0 | 0 |
| `Smb.Cryptography.Tests` with `DOTNET_EnableHWIntrinsic=0` | 0 | 0 |

The server suites passed standalone signed file and filesystem information checks, directory and notification codecs in reused buffers, NTFS size and timestamp notifications, and the SRVSVC and named-pipe fixtures. The client suite passed cleanup under cancellation, open-handle reads across rejected and canceled LOGOFF, and client packet buffer checks. The wire suite reported 79 pinned Go vectors. [Standalone information](../../tests/Smb.Server.Tests/StandaloneInformation.cs) · [Server codec checks](../../tests/Smb.Server.Tests/CodecBufferTests.cs) · [Client cleanup and SRVSVC](../../tests/Smb.Client.Tests/ResponseBufferTests.cs) · [LOGOFF checks](../../tests/Smb.Client.Tests/SessionLogoffTests.cs)

## Overlay cleanup and redirector evidence

Server 2022 used the standalone November 21 fallback disk because the shared guest was running. Server 2025 used the inactive runbook disk and a private copy of its firmware variables. Both used disposable qcow2 overlays, restricted IPv4 QEMU networking, and private loopback SSH forwards. The first 2022 overlay hit an SSH readiness timeout, and a fresh overlay completed the run with the same test media. The runner removed the temporary accounts, shares, and directories. Client and server SMB policy snapshots matched before and after the live probe, and the SMB1 client feature was disabled throughout. Both test guests shut down and the overlays and private firmware copy were discarded. [VM runbook](/mnt/storage/VM.md) · [Overlay procedure](windows-native.md#reproduce-the-recheck)

The Windows redirector-to-project-host gate remains open on the `bc01904` evidence. The redirectors' initial multi-protocol NEGOTIATE went unanswered on both the pinned Go and managed hosts. Server 2022 returned Windows error 121 and Server 2025 returned error 64. All eight attempts stopped before SESSION_SETUP, and all six signed Samba controls passed. [Recorded redirector comparison](windows-release-bc01904.md#windows-redirector)
