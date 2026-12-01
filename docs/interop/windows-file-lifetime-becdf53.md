# Abandoned SMB file handles on Windows Server

On 2026-11-26, Windows Server 2022 and 2025 both released abandoned file handles from managed client revision `becdf532c44d4bafc6ef1c90adef499f3868b212` before tree disconnect. Both guests ran the same self-contained `win-x64` Release executables, published from a source export with .NET SDK 10.0.114 and runtime 10.0.14.

| Server Core x64 fixture | Build | `Smb.Client.Tests.exe` exit | Native share probe exit |
| --- | --- | --- | --- |
| Windows Server 2022 Datacenter Evaluation | 20348.587 | 0 | 0 |
| Windows Server 2025 Standard Evaluation | 26100.32230 | 0 | 0 |

The suite ran with no arguments. Its scripted peer checked for one cleanup CLOSE after abandonment, one retry after an explicit CLOSE returned `STATUS_ACCESS_DENIED`, and no duplicate CLOSE after a successful explicit close. [File close tests](../../tests/Smb.Client.Tests/FileCloseTests.cs)

## Native handle release

Each guest served a temporary NTFS share over loopback to the managed client. The client authenticated with a dedicated local NTLM account and required signing. Both sessions negotiated SMB 3.1.1 with share encryption off. Each guest used a private disk overlay and restricted QEMU networking. The 2022 backing disk was the independent November 21 copy. The 2025 overlay used the Server 2025 source disk and private firmware variables. [Fixture setup](windows-native.md#reproduce-the-recheck)

The probe kept one SMB file open as a control and wrote the three bytes `53 4D 42` to it and each target. It dropped the first target directly. For the second, it called `CloseAsync` with an already-canceled token, checked the cancellation error, then dropped the file. A local NTFS open with `FileShare.None` returned Win32 sharing violation 32 for each target while the probe still held a strong reference.

After the file left a non-inlined helper, the probe forced collection, waited for pending finalizers, and retried the exclusive open with a 15-second deadline per target. In all four cases the weak reference cleared, the exclusive reopen succeeded, and the complete three-byte payload matched. At that point Windows still denied exclusive access to the control file, and a read on its original SMB handle returned the payload. The client then removed the target over the same tree. After both cases, it explicitly closed the control, verified exclusive access, removed it, disconnected the tree, and logged off.

The native probe establishes release through Windows file-sharing behavior. The CLOSE request counts and the server-rejected CLOSE case come from the scripted peer. Forced collection bounds the test and gives no timing estimate for ordinary garbage collection. Both shares were empty at cleanup. The runner removed the shares and accounts, shut down the guests, and discarded their overlays.

## Guest output

The following lines were identical on both builds, with PowerShell progress records omitted.

```text
SMB client offline checks passed
Smb.Client.Tests exit=0
filesystem=NTFS
dialect=0x0311 signing_required=True guest=False encrypted=False
abandoned.bin before_gc=ERROR_SHARING_VIOLATION(32)
abandoned.bin collected=True exclusive_reopen=ok bytes=534D42 live_exclusive_open=ERROR_SHARING_VIOLATION live_smb_read=534D42 smb_remove=ok
explicit_close=pre-canceled
canceled.bin before_gc=ERROR_SHARING_VIOLATION(32)
canceled.bin collected=True exclusive_reopen=ok bytes=534D42 live_exclusive_open=ERROR_SHARING_VIOLATION live_smb_read=534D42 smb_remove=ok
live_explicit_close=ok live_exclusive_reopen=ok tree_disconnect=ok logoff=ok
LifetimeProbe exit=0
remaining_files=0
fixture_cleanup=ok
```
