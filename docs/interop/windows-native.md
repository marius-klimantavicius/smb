# Native Windows SMB client

Stock Windows Server 2022 and 2025 redirectors completed signed SMB 3.0.2 file transfers against the managed server. The Windows client and Linux backend independently verified the bytes before deletion. [Post-port verification](windows-native-managed.md)

## Default packaged-client file workflow at `c9b3706`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) each passed all nine SMB Release executables at `c9b3706790de1cb8de2f73b0c661a4f0e03ac279`. Both Server Core x64 guests also passed the cryptography rerun with `DOTNET_EnableHWIntrinsic=0`. The suites ran from a read-only ISO built from the candidate archive with .NET SDK 10.0.114 and self-contained `win-x64` binaries using the .NET 10.0.14 runtime. The wire suite passed 79 pinned Go vectors, and the server suite passed the local backend wrapper read-result and metadata checks. [Offline suite procedure](windows-release-37296c0.md#release-executables)

An independent consumer restored `Smb.Client` and its four SMB dependencies at `1.0.0-winverify.c9b3706` from a fresh local NuGet feed. On each guest the loaded client assembly matched the package member at SHA-256 `e91fcf80ddc8153819b6140579bfe0cef46e4198f6250fb24975c57d94ab8225`. The consumer connected directly to the native SMB server on loopback TCP 445 using the default dialect offer, signing and output sizing options, and effective credit limit of 128. Both temporary NTLM sessions negotiated SMB 3.1.1 with encryption off and signing optional.

Both consumers exited zero after creating, writing, flushing, closing, reopening and reading 65,537 bytes, then deleting the file, disconnecting the tree and logging off. SMB and an exclusive local NTFS reopen verified the same byte sequence with SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. Both native share directories were empty before teardown. The temporary fixture shares, accounts and directories were removed. SMB client and server settings matched before and after the suites and the file workflow, and the SMB1 client feature stayed disabled.

Server 2022 used the standalone November 21 backing disk. Server 2025 used the runbook backing disk and a private firmware variables copy. Both guests used private overlays with restricted IPv4 networking and private loopback SSH forwards. Both shut down and the overlays and firmware variables copy were discarded. Console logs, the package lock, assembly hashes and the probe source are retained locally under `artifacts/verification/windows-release-c9b3706` in the primary checkout. [VM runbook](/mnt/storage/VM.md) · [Overlay procedure](#reproduce-the-recheck)

## Whole-file I/O and timestamps at `8adc571`

On 2026-11-26, Windows Server 2022 Datacenter Evaluation (20348.587) and Windows Server 2025 Standard Evaluation (26100.32230) each passed all nine SMB Release executables at `8adc571f0d09156100746629b445b8f521894f46`. Both Server Core x64 guests also passed the cryptography rerun with `DOTNET_EnableHWIntrinsic=0`. The run used .NET SDK 10.0.114, self-contained `win-x64` binaries and private overlays with read-only test media. Both guests shut down and their overlays were discarded. [Offline suite procedure](windows-release-37296c0.md#release-executables)

The client suite exercised six cases with a scripted peer that held the CLOSE reply. Canceling the share context preserved completed reads, reported a close error after successful writes and preserved earlier I/O errors, including partial read data. Canceling the per-call token during CLOSE allowed successful reads and writes to finish. The wire suite passed 45 pinned Go vectors, including 11 raw Unix seconds/nanoseconds pairs. The server backend metadata and local SET_INFO timestamp tests also passed. [Whole-file CLOSE cases](../../tests/Smb.Client.Tests/WholeFileCloseContextTests.cs) · [Wire vectors](../../tests/Smb.Wire.Tests/go-wire-vectors.txt) · [Local timestamp tests](../../tests/Smb.Server.Vfs.Tests/VfsTests.cs)

A separate managed client authenticated to a temporary native NTFS share in each guest using NTLM and required signing. Both sessions negotiated unencrypted SMB 3.1.1. `WriteFileAsync` and `ReadFileAsync` round-tripped 65,537 bytes of `(17*i + 3) mod 256`, with SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. An exclusive local NTFS reopen verified every byte and EOF. After setting the modification time to `1704164645123456789` Unix nanoseconds, SMB stat and NTFS both returned `1704164645123456700`. Deletion, tree disconnect and logoff succeeded on both guests. Each share was empty before the fixture removed the share, local account and directory.

## Release recheck at `7e6e63c`

Windows Server 2022 build 20348.587 and Server 2025 build 26100.32230
ran all 11 self-contained `win-x64` Release test executables from
`7e6e63cc643c981dcb82a84632df52e942ea2d4d`. Both guests passed every
executable. The 2025 overlay used the runbook's base disk. The 2022 overlay
used an independent full copy of the runbook's base disk from November 21
because the shared guest was running. The guest authentication, SMB dialect
and signing settings were left as found. [Release console and wire excerpts](windows-native-7e6e63c.txt)

For this recheck the two project hosts used their default SMB 3.0.2 ceiling,
signing enabled, encryption optional, and the same synthetic NTLM account.
The Samba 4.22.10 control required signing, used the same ceiling and account,
and disabled multichannel to keep the redirector on the forwarded endpoint.

| Fixture | Server 2022 | Server 2025 | Last completed stage |
| --- | --- | --- | --- |
| Pinned Go `d07dc723`, fresh and Samba-primed addresses | System error 121 | System error 64 | TCP connect. The initial multi-protocol negotiate went unanswered. |
| Managed `7e6e63c`, fresh and Samba-primed addresses | System error 121 | System error 64 | TCP connect. The initial multi-protocol negotiate went unanswered. |
| Samba 4.22.10, signing required | Passed | Passed | Signed SMB 3.0.2 NTLM authentication, tree connect, 256-byte seed read, 4,096-byte write, flush and verified readback, deletion and unmap. |

Both guests had the SMB1 feature disabled and used the SMB1-format
`SMB_COM_NEGOTIATE` wrapper at all project-host addresses. Samba answered
with the SMB2 wildcard `0x02ff` and then negotiated `0x0302`. The project
hosts reproduced the upstream negotiation gap and stalled before
`SESSION_SETUP`. The earlier run below observed direct SMB2 negotiation
on reused addresses with a different dialect policy. The separate loopback
replay passed all 18 direct SMB2 exchanges, including six matched pairs
with server GUIDs normalized. Native signed file serving remains open.
[Matched direct SMB2 replay](windows-direct-negotiate.md)

### Reproduce the recheck

Use the [VM runbook](/mnt/storage/VM.md) and
[PowerShell probe](windows-native-probe.ps1). Create the overlays on
inactive backing disks with `qemu-img create -f qcow2 -F qcow2 -b "$base" "$overlay"`.
The 2022 fallback was the standalone disk at
`/mnt/storage/containers/vsmb-standalone/root-fZoFeDd1/system.qcow2`.
Use QEMU user networking with
`restrict=on,ipv6=off`, per-guest SSH forwards, and guest TCP 445 forwards
with metadata logging as described below. Keep the 2025 firmware variables in
a private copy.

Build the managed host and publish the test executables from the tested
revision. Use a disposable source export for publishing because restoring the
Windows RID updates the package lock files.

```sh
dotnet build src/Smb.Host/Smb.Host.csproj -c Release -p:RestoreLockedMode=true
for project in tests/*.Tests/*.csproj; do
    suite=$(basename "$project" .csproj)
    dotnet publish "$project" -c Release -r win-x64 --self-contained true \
        --artifacts-path "$run/build" -o "$run/cd/$suite" || exit 1
done
xorriso -as mkisofs -quiet -J -R -V SMBPORTCHECK -o "$run/suites.iso" "$run/cd"
```

Mount the ISO as a read-only virtual CD, use `Get-Volume` to find
`SMBPORTCHECK`, and launch each suite's `.exe` from its matching directory.
Run the executables from a writable working directory such as `$env:TEMP`.
Start the two Linux fixtures in separate shells and run the direct SMB2
comparison as a separate loopback check.

```sh
export GOTOOLCHAIN=go1.26.0 GOWORK=off
pin=github.com/sonroyaalmerol/go-smb-server@v0.2.1-0.20260715123731-d07dc723a292
upstream=$(go mod download -json "$pin" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')
(cd "$upstream" && go build -mod=readonly -o "$run/go-default" ./examples/ntlm-auth)
"$run/go-default" --addr 127.0.0.1:0 --dir "$go_share"
dotnet src/Smb.Host/bin/Release/net10.0/Smb.Host.dll ntlm-auth --addr 127.0.0.1:0 --dir "$managed_share"
python3 tests/Smb.Server.Tests/compare-native-negotiate.py src/Smb.Host/bin/Release/net10.0/Smb.Host.dll
```

Map `10.0.2.100` to Go and `10.0.2.101` to the managed host. Run the
Samba control on `10.0.2.102` through `10.0.2.104` first and stop Samba
before routing `10.0.2.103` to Go and `10.0.2.104` to the managed host.
The Samba fixture used the pinned Alpine image and packages from
[the dialect matrix](../../tests/Smb.Client.Tests/Reference/dialect-matrix.md),
with the share, seed and signing configuration below. Run the probe with
a unique `-Tag` for each mapping and use `-SeedIsZero 1` for Samba or
`0` for the project hosts.

```powershell
.\windows-native-probe.ps1 -Endpoint 10.0.2.102 -User 'WORKGROUP\alice' -Password secret -Tag samba -SeedIsZero 1
```

For a signed-transfer acceptance run, pass `-RequireSigned`. When the machine running the probe has direct access to the server's backing directory, also pass `-BackingDirectory` with its filesystem path. The probe compares all 4,096 bytes through that path before deleting the UNC file and checks that the backing file disappears. For a server on another machine, verify the bytes on that machine during the transfer.

## Original native probes

Windows Server 2022 build 20348.587 and Server 2025 build 26100.32230 ran the same native share probe against Go `d07dc723`, C# Release `4618261`, and Samba 4.22.10. Both guests were Server Core. Each used a disposable qcow2 overlay and a restricted QEMU network with explicit TCP 445 forwards to loopback fixtures. [VM runbook](/mnt/storage/VM.md) · [Console and protocol log](windows-native.txt)

| Fixture | Server 2022 | Server 2025 | Last successful stage |
| --- | --- | --- | --- |
| Go and C#, server defaults (maximum SMB 3.0.2) | System error 121 | System error 64 | TCP connected. Both servers left the initial multi-protocol negotiate unanswered. |
| Go with an SMB 2.1 maximum, C# requiring signing with an SMB 3.0.2 or SMB 2.1 maximum | System error 121 | System error 64 | TCP connected. The initial negotiate was again unanswered, including when both clients required signing and offered SMB 2.1 or higher. |
| Go with an SMB 2.1 maximum, on a previously used endpoint | System error 121 | System error 64 | Direct SMB2 NEGOTIATE returned success with dialect `0x0210` and security mode `0x0001` (signing enabled). |
| C# with an SMB 3.0.2 maximum and required signing, on a previously used endpoint | System error 121 | System error 64 | Direct SMB2 NEGOTIATE returned success with dialect `0x0302` and security mode `0x0003` (signing enabled and required). |
| Samba 4.22.10 requiring signing, maximum SMB 3.0.2 | Passed | Passed | Signed NTLM session and file operations, including 256-byte seed read, 4,096-byte write/flush/readback, deletion, and unmap. |

The initial Windows request used the SMB1-format `SMB_COM_NEGOTIATE` wrapper with the SMB1 client feature disabled on both guests. Samba answered with the SMB2 wildcard dialect `0x02ff`, then selected SMB 3.0.2 from the subsequent SMB2 request. On the previously used endpoints, Windows sent a direct SMB2 request, received the Go or C# response, closed the connection, and retried with the wrapper. Neither test reached `SESSION_SETUP`, so authenticated file serving remains unverified on both servers. The extra direct SMB2 flows seen while the first Samba control was active were multichannel probes to Samba's advertised container IP, which overlapped the Go fixture's virtual IP. The endpoint reuse check ran with Samba multichannel disabled and the Samba process stopped before switching the forwards. [Microsoft SMB2 negotiation and Windows client behavior](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a64e55aa-1152-48e4-8206-edd96444e7f7)

## Repeat the run

1. Check the shared VM status in the runbook. Create private overlays with `qemu-img create -f qcow2 -F qcow2 -b "$base" "$overlay"` and copy the 2025 firmware variables file. Boot with `restrict=on,ipv6=off`, an unused loopback SSH host forward, and separate guest TCP 445 forwards. A forward can use `guestfwd=tcp:10.0.2.100:445-cmd:/path/to/relay`, where the relay copies bytes to and from a loopback listener. Record direction, SMB command, response status, dialect, and signed bit. The log retains those fields and NTLM message types.
2. Export a temporary writable directory as `share` on each loopback listener. Create `seed.bin` containing the bytes 0 through 255. Use the Go `examples/ntlm-auth` sample and the C# Release `Smb.Host ntlm-auth` command with `--addr 127.0.0.1:0 --dir "$share"`. The sample account is `WORKGROUP\alice` with the synthetic password `secret`. For Go SMB 2.1, add `server.WithDialect(0x0210)` to the example's `server.New` options in a temporary fixture. For C#, add `--require-signing --dialect 0302` or `--require-signing --dialect 0210`.
3. Set up a separate standalone Samba share with a synthetic user, `server signing = mandatory`, `server max protocol = SMB3_02`, and `map to guest = Never`. Use a 256-byte zero seed. Run [the PowerShell probe](windows-native-probe.ps1) from each guest, passing `-Endpoint`, `-User`, `-Password`, a unique `-Tag`, and `-SeedIsZero 1` for the control or `0` for Go and C#. The probe uses the native redirector via `net use` and verifies bytes after closing and reopening the file. Samba reported signed, unencrypted SMB 3.0.2 and the same 4,096-byte SHA-256 on both guests. The control share contained only its seed after the run.
4. For the stricter retest, set `RequireSecuritySignature` to true on the 2022 overlay and set `MinSMB2Dialect` to DWORD `0x210` in `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`, then restart LanmanWorkstation. On the 2025 overlay use `Set-SmbClientConfiguration -Smb2DialectMin SMB210 -Force` and keep its default signing requirement. Repeat the probe. For the endpoint reuse check, set `server multi channel support = no` in Samba, map and unmap each target address successfully against Samba, then stop Samba before redirecting those same guest addresses to Go and C#. Run the probe again without restarting either guest. Shut down both overlays and discard them. [Microsoft SMB dialect configuration](https://learn.microsoft.com/en-us/windows-server/storage/file-server/manage-smb-dialects) · [Microsoft client dialect registry settings](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense)
