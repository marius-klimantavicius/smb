# Windows SMB candidate verification at `2c11a22`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) passed the SMB release verification at `2c11a221b604ea199198403868923cae3fb17bae`. Both guests ran Server Core x64.

## Release executables

.NET SDK 10.0.114 published the archived candidate as self-contained Release `win-x64` executables with .NET 10.0.14 (CoreCLR 10.0.1426.52326). Both guests ran from the same read-only `SMBPORTCHECK` ISO with a writable temporary working directory. [Offline procedure](windows-release-37296c0.md#release-executables)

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

- A still-registered FileId whose local backend handle was explicitly closed returned `STATUS_ACCESS_DENIED` (`0xC0000022`) for QUERY_INFO and `STATUS_INVALID_HANDLE` (`0xC0000008`) for READ. The direct VFS fixture checked the original absolute path, the `GetFileType` operation and Win32 code 6 for stat, and the `read` operation for nonempty reads. [Server fixture](../../tests/Smb.Server.Tests/BackendContract.cs) · [VFS fixture](../../tests/Smb.Server.Vfs.Tests/VfsTests.cs)
- The ordinary Release suite rejected a repeat SMB CLOSE after a successful CLOSE. A supplemental test-only build extended the existing backend fixture to check READ, WRITE, QUERY_INFO and repeat CLOSE after that successful SMB CLOSE. All four returned `STATUS_INVALID_HANDLE` on both guests. The supplemental build used the same candidate product source. [Ordinary CLOSE fixture](../../tests/Smb.Server.Tests/ServerTests.cs) · [Status behavior](../ordinary-smb-api-behavior.md#closed-local-handles)
- The memory example checked short and zero-byte read counts, preservation of the unused buffer tail and SMB EOF at the end of the file. Its timestamp fixture verified FILETIME through SET_INFO, QUERY_INFO, CLOSE, reopen and enumeration. The client suite checked signed Unix nanosecond values, `DateTimeOffset` projections, modification-time aliases and timestamp setters. The historical second-level offset cases run on supported Linux hosts. [Memory reads](../../tests/Smb.Host.Tests/HostTests.cs) · [Memory timestamps](../../tests/Smb.Host.Tests/MemoryTimestamps.cs) · [Client timestamp tests](../../tests/Smb.Client.Tests/FileTimeTests.cs)
- The VFS suite passed nullable transaction and buffered pipe cases, including callback input ownership and handler replacement. The existing standalone SMB server consumer restored `Smb.Server` version `1.0.0-winverify.2c11a22` from a fresh local feed and exited zero on both guests. It verified that empty transactions supply null to the callback and that a nonempty echo uses the callback's copy of the request. [Pipe tests](../../tests/Smb.Server.Vfs.Tests/VfsTests.cs) · [Package consumer](../../tests/packaging/verify.py)

## Packaged client against native NTFS

The existing independent consumer restored `Smb.Client` version `1.0.0-winverify.2c11a22` and its four SMB dependencies from packages built from the candidate archive. The loaded client assembly on both guests matched the package member at SHA-256 `44dafc0fbd4aeee94246c2b88ffd308d73152ec0a56bd71924a88fb5785fb0c4`. [Previous run with the same probe](windows-release-775753e.md#packaged-client-against-native-ntfs)

The consumer required signing, authenticated with a temporary local NTLM account and used the default credit balance. Each Windows server negotiated unencrypted SMB 3.1.1 with security mode `0x0001` and granted 126 credits on the final SESSION_SETUP. The consumer created the file, wrote 65,537 bytes, flushed and closed it, then reopened it for SMB readback. An exclusive local NTFS reopen verified the same bytes and EOF. The SMB and NTFS readbacks both had SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`.

Both consumers exited zero after deletion, TREE_DISCONNECT and LOGOFF. Each share was empty before teardown. The loopback observer recorded signed headers on the final SESSION_SETUP reply and all 14 subsequent requests and 14 replies per guest, including the expected end-of-file READ reply.

## Guest cleanup

Server 2022 used a fresh overlay backed by the standalone November 21 disk. Server 2025 used a fresh overlay backed by the runbook disk and a private firmware variables copy. Restricted IPv4 QEMU networking used a separate loopback SSH forward for each guest. The runners removed the temporary shares, accounts, directories and staged probes. The SMB client and server configurations matched before and after the standalone suites and the native probe, and the SMB1 client feature stayed disabled. Both guests shut down and closed their private SSH forwards. Both overlays and the private firmware copy were discarded. [VM runbook](/mnt/storage/VM.md) · [Overlay procedure](windows-native.md#reproduce-the-recheck)

The suite logs, native SMB header records, probe sources, supplemental fixture patch, hashes and cleanup output are retained locally under `artifacts/verification/windows-release-2c11a22`.
