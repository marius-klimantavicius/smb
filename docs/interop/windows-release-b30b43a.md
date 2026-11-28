# Windows SMB release verification at `b30b43a`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) ran the ordinary SMB release gate from an archive of `b30b43ad481961f201b9caa3db4833b61a9e8364`. Both were Server Core x64 guests. .NET SDK 10.0.114 published self-contained Release `win-x64` executables with .NET 10.0.14. The guests ran them from a read-only ISO with writable temporary working directories. [Release procedure](windows-release-37296c0.md#release-executables)

| Check | Server 2022 exit | Server 2025 exit |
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
| Independent packaged-client NTFS probe | 0 | 0 |

The transport suite passed recovery after an interrupted header or body read and verified that disposal left only the bytes accepted before an interrupted header or body write. Both checks covered client and server roles with owned and borrowed streams. The client suite passed cross-connection buffered copies with unequal negotiated limits. `WriteToWithResultAsync` split five-byte reads across writes capped at three bytes. `ReadFromWithResultAsync` combined reads capped at four bytes into writes capped at seven. Both directions checked short tails, EOF, 13 copied bytes, and final source and destination positions of 15 and 16. [Transport cases](../../tests/Smb.Transport.Tests/TransportTests.cs) · [Buffered copy fixture](../../tests/Smb.Client.Tests/CopyResultTests.cs)

The NTFS probe restored `Smb.Client` and its four SMB dependencies from a fresh local feed at `1.0.0-winverify.b30b43a`. Both guests loaded a client assembly matching the package member at SHA-256 `bb01985ef16e253157379f4452bb9eb7b8d96bbbf95509a6ac1cffcf58196253`. Using default dialer options and a temporary local NTLM account, each probe negotiated unencrypted SMB 3.1.1 with signing optional over loopback TCP 445. Each created, wrote, flushed, closed and reopened a 65,537-byte file, then deleted it, disconnected the tree and logged off. SMB readback and an exclusive local NTFS reopen verified SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. [Packaged-client workflow](windows-native.md#default-packaged-client-file-workflow-at-c9b3706)

All test and probe processes passed. Both native shares were empty before teardown. The runners removed the fixture shares, accounts and directories, verified that SMB client and server settings matched their initial values, and confirmed the SMB1 client feature stayed disabled. Both private guests shut down, their loopback SSH forwards closed, and their qcow2 overlays and private Server 2025 firmware variables copy were discarded. Backing disk and source firmware metadata matched before and after. [Overlay procedure](windows-native.md#reproduce-the-recheck)

Raw suite and probe logs, build logs, hashes, the package lock and the runner sources are retained locally under `artifacts/verification/windows-release-b30b43a` in the isolated checkout.

## Required signing on native NTFS

On 2026-11-26, the same packaged-client file workflow passed on disposable Server 2022 (20348.587) and Server 2025 (26100.32230) guests with `RequireMessageSigning=true` and the default credit limit of 128. The probe restored the five SMB packages at `1.0.0-winverify.b30b43a` from a fresh local feed. The loaded `Smb.Client.dll` matched the package member at SHA-256 `a0d22bd746ea7c9b9b117c25be1fd75ec4795fca6d9b29d4fc51dc33ca0300b1` on both guests.

A loopback relay forwarded frames unchanged to native TCP 445 and recorded SMB header metadata. The client sent NEGOTIATE `SecurityMode=0x0002` and both servers selected `0x0311`. Each authenticated, unencrypted session had 14 signed request/reply pairs, with the signed bit set and nonzero signatures in both directions. The pairs covered TREE_CONNECT, CREATE, WRITE, FLUSH, CLOSE, reopen and READ through `STATUS_END_OF_FILE`, deletion via SET_INFO and CLOSE, TREE_DISCONNECT, and LOGOFF.

Both probes exited zero. SMB readback and an exclusive local NTFS reopen matched all 65,537 bytes at SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. Both shares were empty before the fixtures removed the shares, accounts and directories. Guest SMB client and server settings matched before and after, and SMB1 client remained disabled. Both guests shut down and their private overlays and firmware copy were discarded. The console logs, package lock and probe source are retained locally under `artifacts/verification/windows-required-signing-b30b43a`.
