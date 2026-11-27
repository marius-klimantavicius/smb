# Managed SMB file metadata and compounds

The Linux loopback comparison used `edf04ac` and the corrected managed host built with .NET SDK 10.0.114 and runtime 10.0.14. The NTLMv2 clients negotiated SMB 3.0.2. The native clients were libsmb2 v6.0.0 (`b9444620ba7f26ed216a663bf2282a9427e36c36`) and Ubuntu `smbclient` 4.19.5. Each client operation opened a fresh session against a disposable disk share. [Baseline records](userspace-file-operations-ca8fd93.md)

| Managed workflow | At `edf04ac` | Corrected response |
| --- | --- | --- |
| libsmb2 handle stat | The 84-byte reply produced a successful size in some runs and a client allocator abort in one required-signing run | Returned 2,097,152 bytes in each profile |
| libsmb2 path stat | Signed reply crossed the command boundary during decoding. Sealed reply failed to decode. | Returned 2,097,152 bytes in each profile |
| libsmb2 stat, rename, and unlink of an absent file | Error-body decode failures or timeout | Returned `ENOENT` in each profile |
| Signed `smbclient get` | Stopped at `getattrib` before READ | Issued signed READ and downloaded both files byte-for-byte |
| Signed `smbclient allinfo` | Stopped at class 21 and exited zero | Continued after the unsupported alternate-name query, reported timestamps and attributes, and printed `stream: [::$DATA], 2097152 bytes` |

All three libsmb2 profiles verified upload, FLUSH, backing-file bytes, readback after rename, and deletion. The observer saw signed requests and replies for both signing profiles and transforms in both directions for the sealed profile. Signed `smbclient` also verified upload, listing, rename and deletion with signing required by the client alone and by both endpoints. The payload SHA-256 was `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. The shares were empty at teardown. [Live regression](check-managed-file-operations.py) · [Header observer](observe.py)

The live regression also uploads distinct payloads using backslash-separated SMB paths to two real Linux subdirectories with composed and decomposed spellings of `café`. Signed `smbclient` lists each directory, queries the file size, reads back the exact bytes, renames one file within its directory, and deletes both files. The runner checks the backing paths and confirms that deleting one file leaves the other intact. [Nested path regression](check-managed-file-operations.py)

The managed server writes offsets relative to the response command header for QUERY_INFO, QUERY_DIRECTORY, and READ. A skipped related operation carries the same eight-byte ERROR body as the failing operation in the missing-file fixture. FileAllInformation has a 100-byte fixed portion with a zero FileNameLength. An output limit of at least 101 bytes includes a zero byte to satisfy the Linux CIFS packed structure's minimum. Class 22 returns the unnamed data stream for ordinary files. Class 21 and class 48 return `STATUS_NOT_SUPPORTED` because the backend exposes neither 8.3 aliases nor normalized paths for open handles. The replay covers corrected managed behavior and retains the original pinned Go expectations. [QUERY_INFO handling](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d64e0451-64a2-425a-848e-52a7dddab7b9) · [QUERY_DIRECTORY response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/4f75351b-048c-4a0c-9ea3-addd55a71956) · [READ response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3e3d2f2c-0e2f-41ea-ad07-fbca6ffdfd90) · [ERROR response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d4da8b67-c180-47e3-ba7a-d24214ac4aaa) · [Replay fixtures](../../../tests/Smb.Server.Tests/Reference/README.md#directory-pages-and-compound-query-offsets)

At `5f88f1c`, Ubuntu Samba 4.19.5 `smbclient` and libsmb2 v6.0.0 each passed all three profiles on Linux. The combined server changes allowed encrypted tree validation, file metadata queries, the 2 MiB upload and download, nested Unicode path operations with `smbclient`, and cleanup. The observer verified SMB transforms in both directions during encrypted operations. Earlier builds stopped at encrypted tree validation. [Original encrypted tree validation failure](smbclient-bc01904.md#encrypted-tree-validation)

## Rerun at `20ea2e5`

On 2026-11-27 the existing checker exited 0 against a locked Release build from Git revision `20ea2e55c12e4d2e0f0f585cb45fc6085e874791`, using .NET SDK 10.0.114 and runtime 10.0.14. It used the repository wrapper linked to libsmb2 v6.0.0 (`b9444620ba7f26ed216a663bf2282a9427e36c36`) and Ubuntu `smbclient` 4.19.5 (`2:4.19.5+dfsg-4ubuntu9.8`). [Console excerpts](file-service-20ea2e5.txt)

| SMB 3.0.2 profile | libsmb2 | `smbclient` |
| --- | --- | --- |
| Client-required signing | Pass | Pass |
| Client- and server-required signing | Pass | Pass |
| Encryption required | Pass | Pass |

The checker verified signed replies or two-way transforms as appropriate, byte-exact 2 MiB transfers, metadata, rename and removal. The libsmb2 missing-file checks and the `smbclient` directory listings and nested Unicode path checks passed. All three disposable backing shares were empty at teardown. The hosts exited, their loopback relays closed, and the checker removed its temporary tree. [Kernel CIFS results for the same revision](kernel-cifs.md#file-service-at-20ea2e5)

## Reproduction

Install `smbclient` and build the libsmb2 wrapper from the pinned library. Supply its binary to the regression runner. The runner starts the Release host on ephemeral loopback listeners and uses only its built-in fixture credentials. [libsmb2 build setup](README.md#reproduction)

```sh
dotnet build src/Smb.Host -c Release
python3 -B docs/interop/Linux/check-managed-file-operations.py \
    src/Smb.Host/bin/Release/net10.0/Smb.Host.dll /path/to/libsmb2-client
```
