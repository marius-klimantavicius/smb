# SMB platform checks at `0cd490b`

The 2026-11-26 recheck used .NET SDK 10.0.114 and CoreCLR 10.0.14 on Linux x64 and under Wine 10.0. Both pinned Go module ZIPs matched the recorded SHA-256 hashes. Go 1.26.0 built the client from go-smb2 `82da9adcf15307deb147fbe4a0732d0e0b657e2c` and the VFS fixtures against go-smb-server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. [Source pins and archive hashes](../upstream-baseline.md#source-integrity)

## 32-bit client and transport

- The Linux Go 386 executable was ELF32 for Intel 80386. Its `ReadFile` trace and the Go amd64 trace both matched the checked-in TSV byte for byte, with 35 READ requests across 16 cases and SHA-256 `d4b9757feed9678103e9726c3deb0f45595be105b76fa2c8ba09f9a22bfbc925`. The managed Release client replay passed on Linux x64 and under Wine. The `win-x86` publish contained an Intel 80386 PE32 apphost and CoreCLR, and a startup hook in the test process reported `.NET 10.0.14 X86, IntPtr.Size=4`. [Trace and reproduction](../../tests/Smb.Client.Tests/README.md#pinned-go-whole-file-read-vectors)
- The ten allocation-free capacity results matched between Go 386 and the production managed helper in that x86 process. The Go probe used the native-width constants and `Share.ReadFile` statements preceding the buffer allocation. A signed hint of `-4294966273` gave `1024` bytes, `-2147483650` gave `2147483647`, `2147483645` gave `2147483646`, and both `2147483646` and `9223372036854775806` gave `2147483647`. Adding the EOF byte to `9223372036854775807` wrapped to the `512`-byte minimum. [Managed capacity cases](../../tests/Smb.Client.Tests/ResponseBufferTests.cs)
- `TestFileOffsetBoundary` and `TestServerCopyOffsetBoundary` passed with `GOARCH=386` and `GOARCH=amd64`. Their managed equivalents passed in the same client runs. The scripted three-byte transfers with a two-byte limit sent offsets `0x7ffffffffffffffe` and `0x8000000000000000`. Positional I/O preserved position, sequential I/O advanced to `-9223372036854775807`, and the buffered copies stopped after two bytes when the next operation began at a negative position. The second server-side copy chunk sent both offsets with the high bit set and advanced the source position to the reported EOF. [File offset fixture and reproduction](../../tests/Smb.Client.Tests/README.md#pinned-go-file-offset-boundary)
- All 14 managed Direct-TCP cases passed on Linux x64 and under Wine x86, including the frame length limits, socket half-close, and buffered-frame reads with an open writer. [Transport suite](../../tests/Smb.Transport.Tests/Program.cs)

## Linux and Wine VFS

The managed VFS suite passed on Linux x64 ext4, with the Windows-only metadata case bypassed by its OS check. The pinned Go VFS fixture passed on the same filesystem with the race detector, and the standalone filename-pattern fixture passed. The Go Linux 386 VFS run passed nine cases and skipped its 64-bit Linux timestamp boundary test. [VFS fixtures and reproduction](../../tests/Smb.Server.Vfs.Tests/Reference/README.md)

The full managed Wine x86 run stopped at the closed-handle creation-time assertion. Invoking the 21 existing cases individually in the same published process gave 18 normal returns, including three Unix-only cases that returned early, and the following three failures. A separate .NET file API control in the same Wine prefix reproduced the filesystem observations. The prefix used ext4. [Managed VFS cases](../../tests/Smb.Server.Vfs.Tests/Program.cs)

| Case | Wine x86 result | .NET file API control |
| --- | --- | --- |
| Local path operations after close | The reported creation time changed during a creation-only VFS update. | Changing only access and write times also changed `File.GetCreationTimeUtc`. |
| Windows local file and directory metadata | The initial filesystem metadata assertion failed after timestamp and attribute setup. | Setting access and write times changed reported creation time. Setting `System` on a file still left only `Archive` in `File.GetAttributes`. |
| Local share link policy | The backend open of the relative symbolic link `alias.txt` returned `FileNotFoundException`. | `File.CreateSymbolicLink("alias.txt", "regular.txt")` returned, then `File.ReadAllText("alias.txt")` threw `FileNotFoundException` for the same relative link setup. |

## Darwin VFS

The Linux host produced Mach-O test executables from the pinned Go VFS package and standalone filename-pattern fixture using `GOOS=darwin CGO_ENABLED=0 go test -c` with `GOARCH=amd64` and `arm64`. `dotnet publish tests/Smb.Server.Vfs.Tests -c Release -r <rid> --self-contained true` succeeded for `osx-x64` and `osx-arm64`. `file` identified the expected architecture in each Go executable, managed apphost and `libcoreclr.dylib`. [VFS fixture setup](../../tests/Smb.Server.Vfs.Tests/Reference/README.md)

Reflection on the two published managed assemblies reported a 144-byte buffer in both Darwin readers. A Go compile-time probe using `unsafe.Sizeof` and `unsafe.Offsetof` passed for both targets against Go 1.26.0's generated `syscall.Stat_t` and `Timespec`. Device, mode, inode, mtime seconds, mtime nanoseconds and file size start at byte offsets `0`, `4`, `8`, `48`, `56` and `96`, with widths `4`, `2`, `8`, `8`, `8` and `8` bytes. The managed entry points agree with the XNU header declarations, which use `fstat$INODE64` and `fstatat$INODE64` on x64 and unsuffixed names on arm64. `utimensat`, `AT_FDCWD=-2`, `AT_SYMLINK_NOFOLLOW=0x20` and `UTIME_OMIT=-2` also agree with the headers. [Apple symbol macros](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/bsd/sys/cdefs.h) · [Apple stat declarations](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/bsd/sys/stat.h) · [Apple file flags](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/bsd/sys/fcntl.h)

Native coverage remains open. The current environment was Linux, the available SSH and VM inventory listed no Mac, and the checkout had no configured remote for a project runner. The missing record is a native run on APFS with the macOS version and process architecture, successful .NET resolution and execution of `fstat`, `fstatat` and `utimensat`, the stored mtime and its preservation for access-only and creation-only updates, matching handle and listing metadata, and both passes of the directory mutation case. The x64 and arm64 runs cover different symbol names. The managed Release suite and the Go `TestPortLocalPartialTimestamps` and `TestPortDirectoryEntryMetadataTiming` fixtures exercise these paths. The separate timestamp rollover vectors currently cover Linux and Windows. [Native reproduction commands](../../tests/Smb.Server.Vfs.Tests/Reference/README.md)

## Recheck at `bc01904`

On 2026-11-26, the full managed client and all 26 Direct-TCP cases passed on Linux x64 and under Wine 10.0 using .NET 10.0.14 and SDK 10.0.114. The two self-contained `win-x86` executable and CoreCLR pairs were PE32 Intel 80386. A startup hook in each Wine process reported `.NET 10.0.14 X86, IntPtr.Size=4`. The client suite checked the ten allocation-free capacity cases with x86 expectations and replayed whole-file reads and signed 64-bit offset rollover. The updated transport suite exercised caller-owned socket and stream handoff, split writes, partial-read cancellation and resumption, and frame length boundaries. [Client checks](../../tests/Smb.Client.Tests/ResponseBufferTests.cs) · [Transport checks](../../tests/Smb.Transport.Tests/Program.cs)

The verified pinned Go archives built with Go 1.26.0. The Linux 386 and amd64 clients each reproduced all 35 READs in 16 cases byte for byte, with the SHA-256 above. Both architectures passed the two offset tests. The pinned client and server passed their Direct-TCP stream call fixtures on Linux 386. [Read and offset reproduction](../../tests/Smb.Client.Tests/README.md#pinned-go-whole-file-read-vectors) · [Go transport fixture setup](../../tests/Smb.Transport.Tests/Reference/README.md)

From a disposable checkout with Wine 32-bit support installed, publish and run both executables with the same fresh 32-bit prefix. The client runner derives its capacity expectations from the actual process width.

```sh
work=$(mktemp -d)
for project in Smb.Client.Tests Smb.Transport.Tests; do
    dotnet publish "tests/$project" -c Release -r win-x86 --self-contained true -o "$work/$project"
    file "$work/$project/$project.exe" "$work/$project/coreclr.dll"
    xvfb-run -a env WINEARCH=win32 WINEPREFIX="$work/wine32" WINEDEBUG=-all wine "$work/$project/$project.exe"
done
```

The VFS test project targets `net10.0` and selects the architecture through the publish RID. Both `osx-x64` and `osx-arm64` self-contained publishes succeeded. The Go VFS fixtures cross-compiled for both Darwin architectures. The managed layout inspection on Linux and the Go compile-time checks reproduced the 144-byte size and stat offsets above. The managed and pinned Go fixtures ran on Linux x64 ext4. Both recorded `1704164645.123456789` through the partial updates and listed `a:1 b:3` during mutation and `a:1 b:3 d:4` on the second pass. [Native VFS reproduction](../../tests/Smb.Server.Vfs.Tests/Reference/README.md#native-macos-vfs)

The available environment was Linux x64. The configured SSH targets and VM inventory contained no authorized native Mac, and the repository had no configured remote or checked-in runner workflow. The Darwin results cover cross-publishing and layout checks only. Native APFS evidence still needs an Intel x64 run and an Apple silicon arm64 run recording the macOS version, process architecture, APFS volume, successful `fstat`, `fstatat` and `utimensat` paths, the stored nanosecond mtime before and after both partial updates, matching handle and listing metadata, and both directory mutation passes. The separate rollover vectors still have Linux and Windows expectations only.
