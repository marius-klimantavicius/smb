# Windows SMB verification at `b01253b`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) passed the VFS, Host and Wire Release suites and an independent metadata consumer. Both guests ran Server Core x64. The run covered the local byte-pattern API from `4dfe7013921357a836d27df91abf4694e14af83e` and the writable NEGOTIATE context API at the tested revision, `b01253bf5a2369c022b2b4ec19002f029c3673ef`. The tested revision also contains the separate DirFS ownership comparison at `7f6e41e01e8b06198a7b6b085be42be205d883d7`.

The executables were published from an archive of the tested revision with .NET SDK 10.0.114 in self-contained Release `win-x64` mode. Both guests reported CoreCLR 10.0.1426.52326. They ran from a read-only ISO with a private writable temporary directory. The independent executable referenced the archived libraries and called their public APIs. Its loaded `Smb.Server.dll` and `Smb.Wire.dll` matched the corresponding Release suite assemblies by SHA-256 on both guests. [Release procedure](windows-release-37296c0.md#release-executables)

| Executable | Server 2022 exit | Server 2025 exit |
| --- | ---: | ---: |
| `Smb.Server.Vfs.Tests` | 0 | 0 |
| `Smb.Host.Tests` | 0 | 0 |
| `Smb.Wire.Tests` (79 pinned Go vectors and wire parse checks) | 0 | 0 |
| `WindowsMetadataConsumer` | 0 | 0 |

## Local directory search on NTFS

`LocalBackend` returned `café.txt` from `IHandle.EnumerateBytes` with name bytes `636166C3A92E747874`, zero size and a regular-file flag. The call left the input array intact. The consumer overwrote that array with `636166C3A82E747874` (`cafè.txt`) before advancing the deferred enumeration. The original listing still returned `café.txt`, and a fresh search with the edited bytes returned `cafè.txt`. Replacing the whole array with asterisks before enumerating the original listing again still returned only `café.txt`. Overwriting the returned name byte array left subsequent `GetUtf8NameBytes` calls unchanged.

| UTF-8 search pattern | Entries returned in order on both guests |
| --- | --- |
| `caf?.txt` | `cafè.txt`, `café.txt` |
| `?.txt` | `日.txt` |
| `caf[è-é].txt` | `cafè.txt`, `café.txt` |
| `*.txt` | `cafè.txt`, `café.txt`, `plain.txt`, `日.txt` |
| `猫.*` | `猫.log` |
| `CAFÉ.txt` | None |
| `absent*.txt` | None |

Every byte-pattern result matched the string overload, including order. The fixture included `child\日.txt` to check that the searches stayed within the opened directory.

## Caller-owned NEGOTIATE context data

The consumer parsed a valid SMB 3.1.1 NEGOTIATE request body at offset 5 of a backing array. It received a 38-byte preauthentication payload at body offset 48 and a 4-byte signing payload at offset 96, in wire order. Writes through the views changed the packet and the parsed `NegotiateContext.Data`. A write directly to the packet appeared in the writable preauthentication view and in `NegotiateContext.Data`. Comparing the entire backing array confirmed the three intended byte edits and preserved the headers, alignment padding and bytes outside the body.

Reparsing a second valid offer refilled the caller-supplied context list with one entry. The first offer's two views kept their original lengths and backing array. After reparsing, a write through the retained view set the first offer's salt byte to `D3`. A write through the current view independently set the second offer's salt byte to `D4` and appeared in the refilled list. [Public API](../../src/Smb.Wire/Negotiate.cs#L94)

## Guest isolation and test scope

Server 2022 used a private qcow2 overlay of the documented November 21 standalone backing disk. Server 2025 used a private overlay of the runbook disk and a private copy of the EFI variables. QEMU used restricted IPv4 user networking with separate loopback SSH forwards. On both guests, the before and after SMB client and server configuration snapshots matched, SMB1 client was disabled throughout, and the temporary workspace was removed. Both guests shut down, both SSH forwards closed, and the overlays and EFI variables copy were discarded. The backing disks and original EFI variables had the same inode, size and modification time before and after. [Overlay procedure](windows-native.md#reproduce-the-recheck)

The focused consumer used valid UTF-8 names on local NTFS and valid NEGOTIATE metadata in caller-owned memory. This run excluded the standalone Kerberos suites, macOS, the network matrix and the previously verified bulk transfers. The optional- and required-signing bulk transfer evidence applies to `b30b43a`. Console logs, binary hashes, the temporary consumer source and the guest runner are retained locally under `artifacts/verification/windows-b01253b`. [Earlier Windows bulk transfer results](windows-release-b30b43a.md)
