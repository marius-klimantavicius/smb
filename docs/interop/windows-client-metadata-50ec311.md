# Windows client metadata verification at `50ec311`

On 2026-11-26, the Release client suite and the independent packaged-client NTFS probe passed on both Server Core x64 guests. The source archive was `2ea45ee2a0731d86237a6a184d387bb4fd8f875a`, with client code at `50ec311fd1293c373a5d87118de81ab4ce8d2cf5`. .NET SDK 10.0.114 published both executables as self-contained `win-x64` builds with .NET 10.0.14.

| Native guest | `Smb.Client.Tests` exit | Packaged probe exit | Files in one successful directory response |
| --- | ---: | ---: | ---: |
| Windows Server 2022 Datacenter Evaluation (20348.587) | 0 | 0 | 128 |
| Windows Server 2025 Standard Evaluation (26100.32230) | 0 | 0 | 128 |

The offline suite ran from a read-only ISO with a writable temporary working directory. The updated timestamp tests cover caller-supplied offsets at the `DateTimeOffset` bounds, record copying, `UpdateFrom` and equality by instant. The scripted peer checks signed Unix nanoseconds, tick projections and timestamp setters. The named-zone cache-change fixtures run on supported Linux hosts. [Offline procedure](windows-release-37296c0.md#release-executables) · [Timestamp fixtures](../../tests/Smb.Client.Tests/FileTimeTests.cs) · [Linux results](../../tests/performance/client-metadata-2c11a22.md)

The independent probe restored `Smb.Client` and its four SMB dependencies at `1.0.0-winverify.50ec311` from a fresh local feed. On both guests, the loaded `Smb.Client.dll` matched the package member at SHA-256 `1aed210253616559940107bc963b3af65e80ab6a498af7070da07b9326bdb3ab`. The probe used a temporary local NTLM account on an ordinary NTFS-backed share. Both servers negotiated signed, unencrypted SMB 3.1.1.

The probe seeded four distinct NTFS FILETIMEs per file and read them back with `GetFileInformationByHandleEx` before comparing SMB results. `SmbShare.StatAsync`, `SmbDirectoryFileSystem.StatAsync` and `SmbFile.StatAsync` matched on pre-epoch, winter and summer files. `SmbDirectoryFileSystem.ReadDirectoryAsync` matched the four times and size of every returned file. Both servers sent all 128 files in one signed 11,408-byte QUERY_DIRECTORY payload, followed by `STATUS_NO_MORE_FILES`. Each result matched raw NTFS at 100 ns resolution, preserved the expected local clock reading and offset in the `DateTimeOffset` projection, and returned null for all four exact local offset properties. The modification-time aliases matched last write time. With Windows set to `Eastern Standard Time`, the pre-epoch write time was `-2051124954234567900` Unix ns and projected to `1905-01-01T22:04:05.7654321-05:00`. The 2024 winter and summer projections used `-05:00` and `-04:00` respectively.

Each share was empty before teardown. The runners restored UTC, removed the temporary shares, accounts and staged files, and verified the SMB configuration against its initial values. Both guests shut down, their private SSH forwards closed, and their overlays and the Server 2025 firmware variables copy were removed. [Overlay procedure](windows-native.md#reproduce-the-recheck)

The probe source, package lock, console logs, SMB header observations and cleanup records are retained locally under `artifacts/verification/windows-client-metadata-50ec311` in the primary checkout.
