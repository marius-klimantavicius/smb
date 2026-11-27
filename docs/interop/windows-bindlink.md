# Windows BindFlt against the managed SMB server

On November 27, 2026, Windows Server 2025 Standard Evaluation Server Core x64 build 26100.32230 bound an existing regular NTFS file to an existing file on the managed server. The client used `WORKGROUP\alice` with NTLMv2 and negotiated signed, unencrypted SMB 3.0.2. The tested build used base revision `5f88f1c` and the changes committed as `70fc8283536fa75fbc17a58eb2097b7c6010d9ed`. [Console and wire evidence](windows-bindlink.txt)

Both `CreateBindLink` and `RemoveBindLink` returned `0x00000000`. The probe used default bind flags and zero exceptions. An open through the local path first read the remote seed. The probe then opened the existing file for each write, requested write-through, flushed to disk, closed, and reopened both Windows paths. An independent Linux process read the server's backing file between writes and compared every byte with the expected sequence.

| Operation | Verified through | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Write through the bound local path | Reopened local path, reopened UNC path, Linux backing file | 4,096 | `6fe3b5331d93304b81d4b38edb40abd560ae241e63e692acb4eeb6f83d98662c` |
| Write through the UNC path | Reopened local path, reopened UNC path, Linux backing file | 4,096 | `7f6f9494394cc09f15e746b34684624638f548fea7967be6e292db207812917c` |

Removing the link restored the original 29 bytes, file attributes, and last-write timestamp. The remote file retained the UNC write. The probe removed the SMB mapping and all Windows fixtures. The host verifier removed the backing file and confirmed that the share directory was empty. The same Server 2025 guest also passed the local-to-local shadow link, signed Samba 4.19.5 SMB 3.0.2 control, and direct managed UNC write and reopen control. Both Windows overlays shut down and were removed. The base disks and firmware matched their pre-run size and timestamps. [Recorded controls and teardown](windows-bindlink.txt)

## Combined main recheck

The committed probe passed on Server 2025 build 26100.32230 against main at `20ea2e55c12e4d2e0f0f585cb45fc6085e874791`, which includes the Linux write-capacity status mapping. The connection used signed, unencrypted SMB 3.0.2. Both 4,096-byte writes matched the table above through both reopened Windows paths and independent reads from the Linux host. Both BindFlt calls returned success. Unbinding restored the original local bytes, file attributes and last-write time, and the backing file retained the final UNC write.

Server 2025 and Server 2022 build 20348.587 each passed eight of the nine self-contained Windows Release executables and the cryptography rerun with `DOTNET_EnableHWIntrinsic=0`. On both guests the server suite initially hit a Windows sharing violation when its independent local reader opened the file while the SMB handle remained open. The fixture correction at `fff0ac015c08e46b2dcae72669e2b4ea51ea2cc0` grants read/write sharing on the read-only local stream and closes it before the SMB delete disposition. The full server suite then passed on both guests and Linux. The probe removed the mapping and fixtures, both private guests shut down, and the base disks and firmware matched their pre-run size and timestamps. [Console, wire and suite results](windows-bindlink.txt)

## API availability

Microsoft documents local and remote backing paths and existing virtual files. The function reference lists `bindlink.dll`. The Microsoft Win32 SDK metadata package `71.0.45-preview` maps both published entry points to `BINDFLTAPI.dll`. The probe verified those exports in the installed System32 DLL and called them with the documented signatures. On Server 2022 Datacenter Evaluation Server Core x64 build 20348.587, `bindflt.sys` was present and `bindfltapi.dll` loaded successfully. Neither entry point was exported on that build. [CreateBindLink](https://learn.microsoft.com/en-us/windows/win32/api/bindlink/nf-bindlink-createbindlink) · [RemoveBindLink](https://learn.microsoft.com/en-us/windows/win32/api/bindlink/nf-bindlink-removebindlink) · [Bindlink overview](https://learn.microsoft.com/en-us/windows/win32/bindlink/bindlink-overview) · [Microsoft Win32 metadata](https://github.com/microsoft/win32metadata)

## Server fixes

The pre-fix managed run completed a signed UNC seed read, then stalled inside `CreateBindLink` after opening the share root. Windows had requested zero credits during its initial SMB2 negotiation. The server returned 8,191, then granted only one credit per request while the client kept requesting 33. A request-aware grant allowed the client to send its signed directory compound. The server now uses the requested amount and available room under the configured ceiling and provides the required minimum for negotiation and continued requests. [MS-SMB2 credit grants](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/2e366edb-b006-47e7-aa94-ef6f71043ced) · [Windows credit behavior](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a64e55aa-1152-48e4-8206-edd96444e7f7)

On SMB 3.0.2 the server returns `STATUS_NOT_SUPPORTED` for `FileNormalizedNameInformation`. Windows then opens the share root and enumerates the backing filename. The managed reply had used full directory records for `FileNamesInformation`. The fix encodes the names-only record layout and returns an error for unsupported layouts. The signed Windows control exercises the resulting fallback and both writes. [Normalized name query](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d64e0451-64a2-425a-848e-52a7dddab7b9) · [Directory query processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/29dfcc9b-3aec-406b-abb5-0b4fe96712e2) · [Names-only record layout](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/a289f7a8-83d2-4927-8c88-b2d328dde5a5)

The locked Release solution build succeeded with zero warnings and errors. All nine SMB Release test executables passed, as did the 18 direct NEGOTIATE comparisons. The complete pinned replay stopped on the pre-existing locking fixture on `5f88f1c`. That fixture expected an oplock grant after the integrated server change began declining it. [Build and replay excerpts](windows-bindlink.txt)

## Repeat the probe

Create a disposable Server 2025 overlay from the inactive runbook base, and copy its firmware variables for private use. Use a private SSH forward on an unused loopback port. In QEMU user networking, route guest TCP `10.0.2.111:445` to the managed server's loopback listener. The recorded run used a Direct TCP relay to log only SMB headers and command metadata. A QEMU forward with `socat` provides the same routing. [VM runbook](/mnt/storage/VM.md) · [Overlay procedure](windows-native.md#reproduce-the-recheck)

```text
-netdev "user,id=net0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:28825-:22,guestfwd=tcp:10.0.2.111:445-cmd:/usr/bin/socat STDIO TCP:127.0.0.1:28855"
```

Build and start the host from the repository root. Use a new empty share directory dedicated to the fixture.

```sh
dotnet build Smb.slnx -c Release -p:RestoreLockedMode=true
run=$(mktemp -d)
mkdir "$run/share"
dotnet src/Smb.Host/bin/Release/net10.0/Smb.Host.dll ntlm-auth \
    --addr 127.0.0.1:28855 --dir "$run/share" --require-signing
```

Run the verifier in another shell with `run` set to that same directory. The SSH endpoint must open an administrator session in the disposable guest. The verifier provisions an existing `backing.bin` in the empty share and acknowledges the two independent checks from the host. [Linux verifier](run-windows-bindlink.py) · [Guest PowerShell probe](windows-bindlink-probe.ps1)

```sh
cfg=/mnt/storage/containers/wc2025/run-20261118113727850/guest/net/ssh.config
python3 docs/interop/run-windows-bindlink.py --backing-directory "$run/share" -- \
    ssh -F "$cfg" -p 28825 -o 'HostKeyAlias=[127.0.0.1]:22025' \
    -o StrictHostKeyChecking=yes wc2025
```

Use `--mode Local` for the local-to-local control and `--mode Availability` for the DLL and export check on another guest. Use `--mode SmbOnly` for a signed UNC write, flush, reopen, and host comparison. For a Samba control, use a separate empty writable share with mandatory signing and the same disposable credentials, then pass its UNC share root with `--share` and its local disk directory with `--backing-directory`. Shut down and discard the overlay after the run.
