# Native Windows share enumeration at `6045383`

On 2026-11-26, an independent consumer of `Smb.Client` at integrated revision `60453833a6ef0d02a65046196efd97025669eb48` returned the same 68 shares from both native Windows servers. `ListShareNamesAsync` returned `ADMIN$`, `C$`, `IPC$`, then every name from `Smb6045383-00` through `Smb6045383-64` in order, each exactly once. The consumer checked the names against `Get-SmbShare`. The earlier 65-share fixture was recreated with numbered names and descriptions to put share records in the third response fragment. [Earlier Windows listing](windows-release-ca8fd93.md#native-windows-smb-server)

| Windows Server Core x64 | `Smb.Client.Tests` exit | Packaged probe exit | Names in fragment 3 |
| --- | ---: | ---: | --- |
| Server 2022 Datacenter Evaluation 20348.587 | 0 | 0 | `Smb6045383-63`, `Smb6045383-64` |
| Server 2025 Standard Evaluation 26100.32230 | 0 | 0 | `Smb6045383-63`, `Smb6045383-64` |

The probe restored `Smb.Client` and its four SMB dependencies at `1.0.0-winverify.6045383` from a fresh local feed. The loaded client assembly matched the package at SHA-256 `0abafc8217309720646bce93c375f0506c481d60bf55425ece9dc4b08b8c80b7`. The probe and suite ran as self-contained `win-x64` Release builds with SDK 10.0.114 and runtime 10.0.14. The focused client suite also passed on Linux.

Both native sessions used a temporary local NTLMv2 account, required signing and left `Dialer.MaxCreditBalance` at its default effective value of 128. Both negotiated unencrypted SMB 3.1.1, and final SESSION_SETUP granted 126 credits. A loopback observer forwarded the original bytes and recorded the signed final SESSION_SETUP reply and all 10 subsequent signed request/reply pairs. The SRVSVC BIND returned 68 bytes. The enumeration IOCTL returned `STATUS_BUFFER_OVERFLOW` with 1,024 bytes, followed by READ replies of 3,256, 4,280 and 352 bytes. These formed RPC fragments of 4,280, 4,280 and 352 bytes. Pipe CLOSE, IPC$ TREE_DISCONNECT and LOGOFF each succeeded.

The fixture removed all 65 temporary shares, its account and its directory on each guest. The baseline share inventory and SMB client and server policy snapshots matched before and after, and the SMB1 client feature stayed disabled. Both private guests shut down and their overlays and private firmware copy were discarded. The full public listings, guest logs, package lock and probe source are retained under `artifacts/verification/windows-share-enumeration-6045383` in the primary checkout. [Disposable overlay procedure](windows-native.md#reproduce-the-recheck)
