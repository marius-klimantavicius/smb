# Native Windows SMB release gate at `bc01904`

The Windows redirector stopped at the initial multi-protocol NEGOTIATE against both project hosts. Signed file I/O passed against Samba and in the reverse direction from the managed client to Windows NTFS. The redirector-to-project-host release gate remains open. [Console and SMB header excerpts](windows-release-bc01904.txt)

The redirector run tested `bc019045ffb8463a14fbfa463bc6878396ba8a7d` from `main` plus notification test correction `0ff329ed0a258dde7b4be3de51a1c69126895e54`. The Go host was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, built with Go 1.26.0. The managed builds used .NET SDK 10.0.114 and the Windows test executables were self-contained with the .NET 10.0.14 `win-x64` runtime. [Pinned source integrity](../upstream-baseline.md#source-integrity)

## Windows redirector

| Target | Server 2022 Datacenter Evaluation 20348.587 | Server 2025 Standard Evaluation 26100.32230 | Last observed stage |
| --- | --- | --- | --- |
| Pinned Go host, fresh and Samba-primed addresses | Windows error 121 | Windows error 64 | TCP connect and an unanswered `SMB_COM_NEGOTIATE` |
| Managed host, fresh and Samba-primed addresses | Windows error 121 | Windows error 64 | TCP connect and an unanswered `SMB_COM_NEGOTIATE` |
| Samba 4.22.10, mandatory signing, three addresses per guest | Passed | Passed | Signed NTLM session, tree connect, seed read, write, flush, reopen, byte verification, delete and unmap |

Both project hosts used the NTLM sample defaults with the SMB 3.0.2 ceiling, signing enabled and encryption optional. All eight attempts reached TCP and sent the SMB1-format `NT LM 0.12, SMB 2.002, SMB 2.???` offer. Neither host returned an SMB reply or received `SESSION_SETUP`. Both shares retained only the seed. The two hosts dispatch SMB2 headers and leave this legacy-format offer unanswered. The failure reproduces with pinned Go before authentication, share permissions or file operations. The separate direct SMB2 loopback comparison passed all 18 exchanges, including six matched Go and managed pairs and six managed required-signing controls. [Managed header parser](../../src/Smb.Wire/Header.cs) · [Direct SMB2 comparison](windows-direct-negotiate.md)

Samba returned wildcard dialect `0x02ff`, then selected `0x0302` and completed NTLM authentication. All six controls confirmed a signed, unencrypted session in `Get-SmbConnection` and signed SMB success replies for CREATE, WRITE, FLUSH, READ, CLOSE and SET_INFO. Each mapped share returned the 256-byte seed and the reopened 4,096-byte file matched SHA-256 `6fe3b5331d93304b81d4b38edb40abd560ae241e63e692acb4eeb6f83d98662c`. The probes deleted their files and unmapped the shares. Each Samba fixture retained only its seed.

## Managed client to Windows NTFS

The managed client authenticated with a temporary local NTLM account, required signing and negotiated unencrypted SMB 3.1.1 on both guests. It created, wrote, flushed, closed and reopened a 65,537-byte file. The SMB read and an exclusive local NTFS reopen verified every byte and EOF. The file's SHA-256 was `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. After SET_INFO, SMB stat and NTFS both returned `1704164645123456700` Unix nanoseconds for input `1704164645123456789`. The observer confirmed signed requests and replies for every command after session setup, including deletion, tree disconnect and logoff. Both the client and observer exited zero on each guest, and both temporary shares were empty before teardown.

## Windows Release suites

The original `bc01904` server suite timed out on both guests while waiting for the size notification after a signed WRITE with the file still open. The same managed test peer against the pinned Go server on both Windows builds timed out at the same step. The fixture had extended the file from three to seven bytes. NTFS directory enumeration can expose the old size while the writer is still open.

The test now closes the writer before requiring the size notification and accepts either order for the CLOSE reply and notification. It still checks the earlier timestamp-only update, the exact size event and the two independent directory watches. The corrected fixture passed against both servers on both Windows builds and on Linux. All nine SMB Release executables and the crypto rerun with `DOTNET_EnableHWIntrinsic=0` exited zero on both Windows guests. The reverse probe's first runner required a QUERY_INFO that the client's stat obtains through CREATE, and the first redirector runner had a stale managed host path. The paired run used the corrected runner and a fresh overlay for each guest. [Notification fixture](../../tests/Smb.Server.Tests/LocalChangeNotifications.cs)

Main advanced during verification. The nine suites and software-only crypto passed again on both guests at `4cff0329e972a0f6b7e86607d69dc8de74073298` and `d4e86f3a9d2d64165cec84e02d7a7ba9f05b2a7a`, which incorporate main snapshots `3af90d7` and `8fe5407` respectively. The `d4e86f3` rerun also repeated the signed managed-client workflow on both guests with the same readback and NTFS verification. The server and its dependencies have identical sources across the redirector and suite revisions.

## Fixture and policy

Both guests were Server Core x64, so the native workflow used the Windows redirector through `net use` and UNC file operations. Both guests started with the SMB1 feature disabled. The existing redirector signing requirement was off on Server 2022 and on for Server 2025. Client and server SMB policy snapshots matched before and after. The Server 2025 post-run command timed out after recording both configuration snapshots, before it repeated the SMB1 feature check. The later managed-client rerun recorded the feature disabled before and after on both guests. The run used restricted IPv4 QEMU user networking, private loopback SSH forwards, the standalone November 21 fallback disk for 2022 and the inactive runbook disk with private firmware variables for 2025. The Samba control used the pinned Alpine 4.22.10 packages with mandatory signing and multichannel disabled. All fixture servers stopped, both guests shut down and the private overlays and firmware copy were removed. [VM runbook](/mnt/storage/VM.md) · [Overlay and redirector procedure](windows-native.md#reproduce-the-recheck) · [Offline suite procedure](windows-release-37296c0.md#release-executables)
