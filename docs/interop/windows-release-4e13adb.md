# Windows SMB release gates at `4e13adb`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) passed the SMB release gates at `4e13adb2a85521eac9de1abff70690f67c3f512e`. Both guests ran Server Core x64. The nine suites ran from the same read-only ISO, published from the candidate archive with .NET SDK 10.0.114 as self-contained Release `win-x64` executables using .NET 10.0.14. [Offline procedure](windows-release-37296c0.md#release-executables)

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
| Signed packaged client against native NTFS | 0 | 0 |

Both transport logs recorded passes for retaining received payload bytes at EOF and resuming a timed-out Direct TCP read into a replacement caller buffer. Both client suites reached `SMB client offline checks passed` after awaiting the file-read EOF fixtures. These checked clean and truncated EOF in the Direct TCP header and body, the corresponding `EOF` and `unexpected EOF` causes, and preservation of the read buffer and file position. [Transport fixtures](../../tests/Smb.Transport.Tests/TransportTests.cs) · [Client fixture calls](../../tests/Smb.Client.Tests/ResponseBufferTests.cs) · [File-read fixture](../../tests/Smb.Client.Tests/FileIoResultTests.cs)

The existing independent NTFS consumer restored `Smb.Client` and its four SMB dependencies at `1.0.0-winverify.4e13adb` from a fresh local feed. On each guest the loaded client assembly matched the package member at SHA-256 `b819831a0742cc8f576acfd3872d9d3a27769be9ac6453cb99c88561b2d134b5`. The consumer required signing, authenticated with a temporary local NTLM account and used the default effective balance of 128 credits. Both native servers negotiated unencrypted SMB 3.1.1 with security mode `0x0001` and granted 126 credits on the final SESSION_SETUP. [Earlier run with the same probe](windows-release-2c11a22.md#packaged-client-against-native-ntfs)

On each guest the consumer wrote, flushed, closed and reopened the file. SMB and an exclusive local NTFS reopen both verified 65,537 bytes and EOF, with SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. Deletion, TREE_DISCONNECT and LOGOFF succeeded. The loopback observer recorded the signed final SESSION_SETUP reply and all 14 subsequent signed request/reply pairs, including the READ reply with `STATUS_END_OF_FILE`.

Both shares were empty before teardown. The fixture shares, local accounts, temporary directories and staged probes were removed. SMB client and server settings and the share inventory matched before and after both phases. The SMB1 client feature stayed disabled. Both private guests shut down and their loopback SSH forwards closed. Both overlays, the private 2025 firmware variables copy and the test ISO were discarded. The backing disks and original firmware variables matched their baseline file metadata. Console and wire logs, package hashes and cleanup records are retained locally under `artifacts/verification/windows-release-4e13adb` in the primary checkout. [VM runbook](/mnt/storage/VM.md) · [Overlay procedure](windows-native.md#reproduce-the-recheck) · [Separate 65-share enumeration run](windows-share-enumeration-6045383.md)
