# Windows SMB candidate verification at `775753e`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) passed the ordinary SMB candidate gate at `775753e39a6dcaaa3e57f32f3e35cf838ca53336`, including the NTLMv2 username casing change in `f68724f`. Both guests ran Server Core x64.

## Offline Release executables

The archived candidate was published with .NET SDK 10.0.114 as self-contained Release `win-x64` executables using .NET 10.0.14 (CoreCLR 10.0.1426.52326). Both guests ran from the same read-only ISO with a writable temporary working directory. The authentication suite passed with each guest's usual `en-US` culture and system locale. The invariant and NLS globalization environment overrides were unset, and the authentication runtime configuration contained no globalization overrides. The suite checked the Unicode 15.0 uppercase digest over all 1,112,064 Unicode scalars, equivalent derivation for `ıpek` and `Ipek`, and preservation of the original username in a standalone NTLM handshake. [Offline procedure](windows-release-37296c0.md#release-executables) · [Username casing fixtures](../../tests/Smb.Authentication.Tests/Reference/README.md#username-casing)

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

## Packaged client against native NTFS

An independent Release consumer restored `Smb.Client` version `1.0.0-winverify.775753e` and its four SMB dependencies from a fresh local feed built from the same archive. The loaded `Smb.Client.dll` matched the package member on both guests at SHA-256 `7a0b773390be2fdcd7bfb1576934f1bad9871e00916ac4f8c0d4cd47276fdcdd`.

The consumer required signing, used a temporary local NTLM account and left `Dialer.MaxCreditBalance` at its default. Both servers selected unencrypted SMB 3.1.1 with security mode `0x0001` and granted 126 credits on the final SESSION_SETUP. The client wrote 65,537 bytes, flushed and closed the handle, and reopened the file for SMB readback. An exclusive local NTFS reopen verified the same bytes and EOF. Both readbacks had SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`.

Both guests returned success for WRITE, FLUSH, deletion, TREE_DISCONNECT and LOGOFF. The loopback observer recorded the signed final SESSION_SETUP reply and signed headers on all 14 subsequent requests and 14 replies per guest, including the expected end-of-file READ reply. Both consumer processes exited zero, and each share directory was empty before teardown.

## Guest cleanup

Server 2022 used the standalone November 21 backing disk. Server 2025 used the runbook disk with a private firmware variables copy. Both used disposable qcow2 overlays, restricted IPv4 QEMU user networking and private loopback SSH forwards. The fixture accounts, shares and directories were removed. SMB client and server settings matched before and after, and the SMB1 client feature stayed disabled. Both guests shut down, their SSH forwards closed, and the overlays and private firmware copy were discarded. [VM runbook](/mnt/storage/VM.md) · [Overlay procedure](windows-native.md#reproduce-the-recheck)

The suite logs, SMB header metadata, hashes and probe source are retained locally under `artifacts/verification/windows-release-775753e`.
