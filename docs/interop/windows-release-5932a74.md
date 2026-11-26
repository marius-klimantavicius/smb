# Windows SMB regression verification at `5932a74`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) ran the SMB Release suites and served signed SMB 3.1.1 sessions to a separate NuGet consumer. Both guests were Server Core x64. The product source and packages came from `5932a74fe7ab4c6d5a6c3fc61ea55fa596c7d92c`. Commit `870acc4` records the earlier Windows suites and native copy tests at `dbba70b`.

## Release executables

.NET SDK 10.0.114 published the archived source as self-contained `win-x64` Release executables with .NET runtime 10.0.14 (CoreCLR 10.0.1426.52326). The guests ran from a read-only ISO with a writable temporary working directory. `DOTNET_HOST_PATH` selected the Windows runtime on the ISO for the host suite's child processes. [Offline runner setup](windows-release-37296c0.md#release-executables)

Server 2025 passed all suites on the original ISO. On Server 2022, `Smb.Server.Tests` twice exhausted its eight-second scripted peer lifetime waiting for the final CHANGE_NOTIFY table-split reply. The other eight suites and software-only cryptography passed. The test-only descendant `952c4f18c1fbee71d9f1f58d87e757b350d0116b` gives that batch fixture a 30-second peer lifetime. It retains the same watch counts and assertions. The paired rerun replaced only the server suite with the build from that descendant. [Notification fixture](../../tests/Smb.Server.Tests/ChangeNotifyBatches.cs) · [Scripted peer](../../tests/Smb.Server.Tests/Peer.cs)

| Executable | Server 2022 exit | Server 2025 exit |
| --- | ---: | ---: |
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

The client suite verified CLOSE while a sequential READ reply is held, including a successful or rejected READ, retry after rejected CLOSE, cancellation, and stream disposal waiting for I/O. The dial fixture verified caller ownership and queued bytes after rejected negotiation or session setup, cancellation, validation, and handback after LOGOFF. The same suite covered both glob result shapes on the share and DirFS and both sizing modes as the peer changed credit grants. The host suite verified raw memory-backend FILETIME through SET_INFO, QUERY_INFO, CLOSE, reopen and directory enumeration. A write replaced the explicit timestamp, and overwrite truncated the data while preserving the new time. [CLOSE](../../tests/Smb.Client.Tests/FileCloseTests.cs) · [Borrowed streams](../../tests/Smb.Client.Tests/DialTransportOwnershipTests.cs) · [Glob](../../tests/Smb.Client.Tests/DirFsGlobTests.cs) · [Output sizes](../../tests/Smb.Client.Tests/ResponseBufferTests.cs) · [Memory FILETIME](../../tests/Smb.Host.Tests/MemoryTimestamps.cs)

## Packaged client against native NTFS shares

An independent Release consumer restored `Smb.Client` version `1.0.0-winreg.5932a74` and its four SMB dependencies from a private feed. The SHA-256 of its `Smb.Client.dll` matched the package member (`c044fdc96ee443479079852a113abd81c023c71f2709fb02f00f51a466664807`). Each guest authenticated with a temporary local NTLM account and served its own NTFS share. A loopback relay checked signed SMB2 headers through teardown and recorded query lengths and statuses. All eight sessions used SMB 3.1.1 without encryption, and both consumer processes exited zero.

| Public workflow | Result on each Windows build |
| --- | --- |
| Borrowed `NetworkStream` | A pre-canceled dial returned the supplied cancellation token. Dialing again on the same TCP stream completed authentication and mounted the share. LOGOFF left the borrowed stream open. |
| `CloseAsync` during `ReadWithResultAsync` | The relay held the successful signed reply to READ message 57. The client completed signed CLOSE message 58 and cleared the handle while the READ task was still pending. Releasing the reply returned `bc` and advanced the sequential position from 1 to 3. |
| Share and DirFS `GlobOrNullAsync` | Missing literals and client-filtered misses returned null. A wildcard miss with native `STATUS_NO_SUCH_FILE` (`0xc000000f`) returned an empty list. Each matched glob returned its expected path, and `GlobAsync` returned an empty list for the missing literal. |
| NTFS timestamp and data | The client wrote and read back metadata for `written.bin`, and NTFS verified the bytes and the modification time. Input `1704164645123456789` ns yielded `1704164645123456700` ns through both SMB stat and NTFS. The client deleted the file. |

With sufficient credits, both sizing modes charged 16 credits and advertised 1,048,576 bytes for all three affected operations. Both servers returned the expected directory entry, full handle metadata and relative symbolic link target. For the reduced-credit runs, the relay held replies to eight ordinary positional reads after the standard dial. Each held read returned the three seed bytes on release. The relay repeated the hold before the reparse point query because the server granted more credits during the preceding operations.

| Operation | Observed charge | Bounded output at `5932a74` (default then) | Negotiated output at `5932a74` (opt-in then) |
| --- | ---: | --- | --- |
| QUERY_DIRECTORY | 4 | 262,144 bytes. Entry returned and enumeration completed. | 1,048,576 bytes. `STATUS_INVALID_PARAMETER`. |
| QUERY_INFO FileAllInformation | 9 | 589,824 bytes. Handle stat returned size 3. | 1,048,576 bytes. `STATUS_INVALID_PARAMETER`. |
| IOCTL FSCTL_GET_REPARSE_POINT | 4 | 262,144 bytes. The client read the relative target. | 1,048,576 bytes. `STATUS_INVALID_PARAMETER`. |

All three negotiated-size rejections returned status `0xc000000d`. Seek to end, filesystem stat, tree disconnect and LOGOFF still succeeded. An exploratory dial configured with a four-credit maximum instead of holding READ replies reached authentication on both builds, then the connection reset during the first directory workflow. On Server 2025, the relay also recorded a successful signed TREE_CONNECT before that reset.

## Guest cleanup

Server 2022 used the standalone November 21 backing disk. Server 2025 used the runbook disk and a private firmware variables copy. Both used private qcow2 overlays and restricted IPv4 QEMU user networking with loopback SSH forwards. The runner removed the temporary shares, users and files. The before and after SMB client and server settings matched, and SMB1 stayed disabled. Both guests shut down, their SSH forwards closed, and the overlays and private firmware copy were discarded. [VM runbook](/mnt/storage/VM.md) · [Overlay procedure](windows-native.md#reproduce-the-recheck)

The suite console logs, native wire excerpts, probe source, hashes and cleanup output are retained locally under `artifacts/verification/windows-release-5932a74`.
