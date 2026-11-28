# Windows SMB release verification at `1ce3bd3`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) passed the ordinary SMB release checks. Both guests ran Server Core x64. The build used an archive of `1ce3bd3d893a122b660e02c8b7b09aa329eed539`. The verification checkout at `7f43d138d3365d6c15edf9e5398f508b22068ff2` differed only in `docs/release-checklist.md`.

## Offline Release suites

.NET SDK 10.0.114 published the nine suites as self-contained `win-x64` executables with .NET 10.0.14 (CoreCLR file version 10.0.1426.52326). Both guests ran them without arguments from the same read-only `SMBPORTCHECK` ISO, with `%TEMP%` as the working directory. [Offline procedure](windows-release-37296c0.md#release-executables)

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

Both client runs printed `SMB client offline checks passed` after awaiting the metadata-after-CLOSE and copy-after-CLOSE cases. The offline peer exercised QUERY_INFO, SET_INFO and the resume-key IOCTL waiting for credit across successful and denied CLOSE replies. It checked the cleared or retained file ID and the resulting status or success. The counted-reader cases exercised zero-byte and partial-data results, accepting the shared `SmbErrors.EndOfFile` as completion and preserving the caller's distinct `EndOfStreamException("EOF")` and wrapped EOF error. All these cases run on the default path. [Client entry point](../../tests/Smb.Client.Tests/ClientTests.cs) · [Scenario dispatch](../../tests/Smb.Client.Tests/ResponseBufferTests.cs) · [Metadata and copy across CLOSE](../../tests/Smb.Client.Tests/FileMetadataAfterCloseTests.cs) · [Counted and closed copies](../../tests/Smb.Client.Tests/CopyResultTests.cs)

Both wire runs passed 79 pinned Go vectors. Neither guest logged an explicit skip. Platform guards bypassed non-Windows assertions, including Unix umask and directory-enumeration cases, Linux raw directory names and file-size limits, and native Unix timestamp and local-offset cases. The optional live partial-PAC gate was unset. [VFS platform guards](../../tests/Smb.Server.Vfs.Tests/VfsTests.cs) · [Client timestamp guards](../../tests/Smb.Client.Tests/FileTimeTests.cs) · [Optional PAC gate](../../tests/Smb.Server.Tests/ServerTests.cs)

## Signed packaged-client workflow on native NTFS

The independent probe restored `Smb.Client` and its four SMB dependencies at `1.0.0-winverify.1ce3bd3` from a fresh local NuGet feed. On both guests the loaded `Smb.Client.dll` matched the package member at SHA-256 `f99ccc817cc796bba5c992123b888310b9c891f9ce9f78d69e1275fe388f438d`.

The probe connected directly to native SMB on loopback TCP 445 using a temporary local NTLM account. It required message signing and kept the default dialect offer and negotiated output sizing. The credit override remained unset (`MaxCreditBalance=0`), which the dialer resolves to a limit of 128. Both sessions negotiated authenticated, signed, unencrypted SMB 3.1.1. The client validated the established session's reply signatures. [Dialer defaults](../../src/Smb.Client/Dialer.cs) · [Signature verification](../../src/Smb.Client/ClientConnection.cs)

Both probes exited 0 after creating, writing, flushing, closing, reopening and reading a 65,537-byte file, then deleting it, disconnecting the tree and logging off. The SMB read and exclusive local NTFS reopen checked every byte, and the NTFS reopen checked EOF. Both reads matched SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. Both shares were empty before teardown. The temporary shares, accounts, directories and staged probes were removed. SMB client and server settings matched before and after each phase, and the SMB1 client feature remained disabled.

Server 2022 used a private overlay backed by the standalone November 21 disk. Server 2025 used a private overlay backed by the runbook disk and a private copy of the firmware variables. Both guests used restricted IPv4 networking and private loopback SSH forwards. Both shut down, their forwards closed, and the overlays and firmware copy were removed. Console logs, package hashes, the lock file and the probe source are retained locally under `artifacts/verification/windows-release-1ce3bd3` in the primary checkout. [VM runbook](/mnt/storage/VM.md) · [Disposable overlay procedure](windows-native.md#reproduce-the-recheck)
