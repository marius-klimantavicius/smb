# Windows release recheck at `37296c0`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) passed all 12 Release test executables and the SMB cryptography rerun with hardware intrinsics disabled. Both guests were Server Core x64. The managed candidate was `37296c095731617b1265f994e379ba8760f80806`, built using .NET SDK 10.0.114 and published self-contained with the .NET 10.0.14 `win-x64` runtime (CoreCLR file version 10.0.1426.52326).

The 2022 overlay used the independent November 21 fallback disk from the earlier release recheck at `/mnt/storage/containers/vsmb-standalone/root-fZoFeDd1/system.qcow2`. The 2025 overlay used a private standalone copy of the runbook disk and a copy of its firmware variables. Each guest used restricted QEMU user networking with IPv6 disabled and its own loopback SSH forward. Shared guests and host policies were untouched. Both disposable guests were shut down after the run. [VM runbook](/mnt/storage/VM.md) · [Earlier overlay setup](windows-native.md#reproduce-the-recheck)

## Release executables

| Executable | 2022 exit | 2025 exit |
| --- | --- | --- |
| `Kerberos.CacheConsumer.Tests` | 0 | 0 |
| `Kerberos.ConfigurationConsumer.Tests` | 0 | 0 |
| `Kerberos.Tests` | 0 | 0 |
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

The dialer consumer checked wildcard retries, a peer returning two consecutive wildcards, message IDs, persistence of SMB 2.1 on the next connection, and credit requests during both `SESSION_SETUP` rounds through signed logoff. Its credit cases include a zero grant during negotiation and cancellation while waiting after a zero-credit session challenge. The client suite checked same-handle `WriteToWithResultAsync` and `ReadFromWithResultAsync`, including COPYCHUNK success and error, buffered fallback, cancellation, and the `Stream.CopyToAsync` guard. [Dialer consumer](../../tests/Smb.Client.Consumer.Tests/ClientConsumerTests.cs) · [Copy scenarios](../../tests/Smb.Client.Tests/CopyResultTests.cs)

To reproduce the executable run, use a disposable export of the candidate and publish all projects with the Windows runtime. Mount the resulting ISO read-only, find the `SMBPORTCHECK` volume, and launch each executable from its matching volume directory with `$env:TEMP` as the working directory. Set `DOTNET_EnableHWIntrinsic=0` in the guest PowerShell process for the final cryptography invocation. [Windows overlay runbook](windows-native.md#reproduce-the-recheck)

```sh
for project in tests/*.Tests/*.csproj; do
    suite=$(basename "$project" .csproj)
    dotnet publish "$project" -c Release -r win-x64 --self-contained true \
        --artifacts-path "$run/build" -o "$run/cd/$suite" -p:NuGetAudit=false || exit 1
done
xorriso -as mkisofs -quiet -J -R -V SMBPORTCHECK -o "$run/suites.iso" "$run/cd"
```

## Signed file I/O on the native Windows server

Each guest served a temporary NTFS share to the managed client and pinned go-smb2 v1.1.0 (`82da9adcf15307deb147fbe4a0732d0e0b657e2c`, built for Windows amd64 with Go 1.26.0). Both clients ran inside the guest, authenticated by NTLM using a dedicated local account, and set `RequireMessageSigning` on the dialer. No guest-wide SMB settings were changed. A loopback relay forwarded bytes to Windows TCP 445 and recorded only SMB header metadata. [Source integrity](../upstream-baseline.md#source-integrity) · [Earlier native share I/O and seek/sync](windows.txt)

All eight sessions, four per guest, negotiated unencrypted SMB 3.1.1 (`0x0311`). The server advertised signing enabled (`0x0001`). Both clients completed TREE_CONNECT, TREE_DISCONNECT and LOGOFF. The I/O probe captured 29 post-setup requests and 29 replies per session. The seek/sync probe captured nine requests and nine replies per session. Every one carried the signed flag, including the expected EOF and closed-file replies.

| Check | Identical result for both clients on both guests |
| --- | --- |
| Sequential write | 1,048,601 bytes of `(17*i+3) mod 256`, with position 1,048,601 |
| Positional write and UTF-8 append | Wrote `01 02 03 04` starting two bytes before the 1 MiB boundary, without moving the position. Appending `é` wrote two bytes and moved the position to 1,048,603. |
| Readback and EOF | After seeking to zero, the read into an oversized buffer returned 1,048,603 bytes and preserved its three unused bytes. A one-byte read returned EOF and an empty read succeeded. A seven-byte positional read returned the last three bytes. A positional read at EOF returned zero with EOF. Both positional calls preserved the sequential position. |
| Closed-handle I/O | Nonempty read returned zero and `STATUS_FILE_CLOSED` (`0xC0000128`). Sequential and positional writes each returned minus one with the same status. Only the sequential write moved the position, from 1,048,603 to 1,048,602. Empty read returned zero with success. |
| Open and closed seek/sync | End-relative seek to two bytes before EOF and current-relative seek by zero both returned 10 for a 12-byte file. Open sync succeeded. After close, end-relative seek and sync both returned `STATUS_FILE_CLOSED`, and the current-relative seek still returned 10. |
| Same-handle server copy | Each standalone direction started at offset zero on its own file containing `signed SMB self-copy`. The resume-key and COPYCHUNK requests succeeded. Both calls reported 20 bytes copied and position 20. Each NTFS file contained two copies of the 20-byte payload. |
| Cleanup | All fixture files were deleted and the share was empty before removing it and the local account. |

| Data | SHA-256 |
| --- | --- |
| Read buffer, including its three unused bytes | `c6031684fdbb4cda37a696d6674e939cd5f2691b8e75f185c0a8882645311cb7` |
| NTFS file, 1,048,603 bytes | `bfa84619a91a6b5ba0c16f48d76a5d9b4426739e530c4dec90d279d8006247d9` |
| Each self-copy file, 40 bytes | `73033217a6c66c5b5991e085de141fafa226518254bbbc43353c1913a68d6545` |

The first live run flagged the TCP reset that Windows sent after returning signed LOGOFF success. The first runner also failed to retain the process exit codes. The rerun recognized the reset only after a complete signed LOGOFF success and captured the exit codes of both the client and relay. All four client processes and four relay processes per guest exited zero. No managed-only regression was reproduced.

The earlier Windows redirector checks against the repository servers and the Linux interoperability checks retain their original tested revisions and results. [Windows redirector](windows-native.md) · [Linux release gates](Linux/release-gates.md)
