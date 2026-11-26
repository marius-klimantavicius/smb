# Linux userspace SMB file operations at `ca8fd93`

The NTLMv2 file operation findings from `bc01904` all reproduced on managed revision `ca8fd937f0410c0355223f5fbc955599ad487e0b` on 2026-11-26. libsmb2 still performed signed and encrypted readback, rename, and unlink on existing managed files. Handle stat, path stat, and missing-file compounds still failed. `smbclient` still failed signed download and alternate-name metadata, and the encrypted workflow still stopped during tree setup. [Earlier libsmb2 results](libsmb2-file-operations-bc01904.md) · [Earlier smbclient results](smbclient-bc01904.md)

The managed host was built in Release with .NET SDK `10.0.114` and ran on .NET `10.0.14`. The comparison reused pinned Go `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` binaries built with Go `1.26.0`, libsmb2 `v6.0.0` (`b9444620ba7f26ed216a663bf2282a9427e36c36`), and Ubuntu `smbclient` and Samba `2:4.19.5+dfsg-4ubuntu9.8`. The libsmb2 matrix retained its separate Samba `4.22.10` control. Every recorded command used a fresh SMB 3.0.2 session through a loopback observer on Linux x86-64 (`6.8.0-138-generic`). The three managed profiles required signing at the client, required signing at both ends, or required encryption at the server with sealing requested by the client. Only NTLMv2 was exercised. [Transfer wrapper](libsmb2-client.c) · [Observer](observe.py) · [Samba control helper](../../../tests/Smb.Client.Tests/Reference/run-client-example.py)

## libsmb2

The 84 stock-client results and all 84 results with the existing post-decryption diagnostic matched their respective `bc01904` records. The four successful Samba stat records contained fresh file modification times. Client exit statuses, diagnostics, payload hashes, share contents, recorded command fields, and transform counts matched.

| Operation | Managed signed, including server-required signing | Managed encrypted | Pinned Go signed | Pinned Go encrypted | Samba signed and encrypted |
| --- | --- | --- | --- | --- | --- |
| Existing handle `fstat` | `EINVAL` | `EINVAL` | `EINVAL` | `EINVAL` | 2,097,152 bytes |
| Existing path `stat` | Query extends into the next command | Reply decode failure | Error body parse failure | Reply decode failure | 2,097,152 bytes |
| Missing path `stat` or `rename` | Error body parse failure | Reply decode failure | Error body parse failure | Reply decode failure | `ENOENT` |
| Missing path `unlink` | External 12-second timeout, exit 124 | Reply decode failure | Error body parse failure | Reply decode failure | `ENOENT` |
| Existing `rename` | Success | Success | Error body parse failure | Reply decode failure | Success |
| Existing `unlink` | Success | Success | Error body parse failure | Success | Success |

- Standalone `fstat` sends StructureSize 41 with a 40-byte body. The managed and Go replies are `STATUS_INVALID_PARAMETER`. Samba accepts the request and returns 124 bytes of file information.
- In managed path `stat`, CREATE, QUERY_INFO, and CLOSE all return `STATUS_SUCCESS`. The 160-byte QUERY_INFO command starts at frame offset 160 and reports output offset 232 and length 84. The data begins 72 bytes into that command. libsmb2 uses the declared offset relative to its command, so the declared end of 316 exceeds the command's extent. Samba reports command-relative offset 72 and length 124 in a 200-byte command.
- For missing paths, the managed CREATE returns `STATUS_OBJECT_NAME_NOT_FOUND` with an eight-byte SMB2 ERROR body. Each skipped QUERY_INFO, SET_INFO, or CLOSE repeats the status in a 64-byte header. The three-command stat and rename replies fail error-body parsing. The two-command unlink leaves the signed parser waiting for the final body. The encrypted diagnostic recorded authenticated inner replies and the same boundary or error-body failure inside the decoder. Stock libsmb2 logs `Failed to decrypyt pdu` for those decode failures.
- Pinned Go rejects the signed compounds with header-only `STATUS_ACCESS_DENIED`. In encrypted existing-path stat and rename, it accepts CREATE and returns `STATUS_INVALID_HANDLE` for the subsequent related operations. Encrypted existing-file unlink succeeds. [Baseline response layouts and Go causes](libsmb2-file-operations-bc01904.md#response-differences)

All seven profiles verified upload, explicit FLUSH, a backing-file check, and 2,097,152-byte readback before and after the rename attempt. Successful renames preserved the bytes at the new name. Go left the original bytes after its failed renames and signed unlink. Standalone get on an absent path reached CREATE and returned `STATUS_OBJECT_NAME_NOT_FOUND` in every profile. The payload SHA-256 was `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938`. All shares were empty at teardown.

## smbclient

All 56 NTLMv2 cases repeated from `bc01904` matched at the application stage. The 14 added listing and rename calls used the same shares and protection profiles. Wrong-password and absent-share controls still returned `NT_STATUS_LOGON_FAILURE` and `NT_STATUS_BAD_NETWORK_NAME` respectively in all seven profiles. [Baseline exits and wire excerpts](smbclient-bc01904.txt)

| Host and protection | Tree | Seed and payload `get` | `allinfo` | Upload, list, rename, delete |
| --- | --- | --- | --- | --- |
| Managed signed, including server-required signing, and Go signed | Success | Exit 1 at `getattrib`, zero bytes, before READ | Exit 0 with alternate-name error | All succeeded, including listing the correct 2,097,152-byte size |
| Managed and Go encrypted | Exit 1 during negotiate validation | Blocked at tree setup | Blocked at tree setup | Blocked at tree setup |
| Samba signed and encrypted | Success | Both downloads matched | Alternate name and stream size reported | All succeeded |

On managed and Go signed sessions, `get` sends a 41-byte class 18 QUERY_INFO and receives signed success with 84 bytes of `FileAllInformation` at offset 72. Both downloads report `NT_STATUS_INVALID_NETWORK_RESPONSE` before READ. Samba returns 118 bytes for the 16-byte seed and 148 for the long-name payload, then the signed trace shows READ. `allinfo` on either project host stops on class 21 (`FileAlternateNameInformation`) with signed `STATUS_INVALID_PARAMETER`, even though the command exits zero. Samba returns the alternate name and continues to classes 18 and 22. The managed required-signing control still returned security mode `0x0003` in both NEGOTIATE and validation.

The encrypted Go and managed tree probes advertised `0x00000044`, returned SESSION_SETUP success with flag `0x0004`, and exchanged two encrypted requests and replies before `smbclient` printed `NT_STATUS_ACCESS_DENIED`. The loopback observer counts those transforms. The earlier diagnostic established that the failing validation reply carries only `0x00000004`, and the managed handler at `ca8fd93` still writes that value. Samba completed both download checks under encryption. The seed SHA-256 was `6a9101f073176640a7f42e34d5657f99c1b62df18feea80d5c36bb1cf93b049b`. Every successful upload matched the payload on disk. [Earlier validation diagnostic](smbclient-bc01904.md#encrypted-tree-validation) · [Managed validation handler](../../../src/Smb.Server/ServerCommands.cs)

## Status of the four-change trial

The temporary `bc01904` build covered 36 managed calls across the three protection profiles. It returned the correct sizes for handle and path stat and `ENOENT` for missing stat, rename, and unlink. All four changes from that trial remain open at `ca8fd93`. [Earlier trial and compatibility decision](libsmb2-file-operations-bc01904.md#compatibility-decision)

| Trial change | Behavior at `ca8fd93` |
| --- | --- |
| Accept a 40-byte empty-input QUERY_INFO as a standalone or final command | The parser still requires 41 bytes there. `c2d7d7d`, already present at `bc01904`, preserved acceptance of a 40-byte body only when a following compound command supplies the extra byte. The production path stat already reaches QUERY_INFO for that reason. |
| Write a command-relative QUERY_INFO output offset | Compound path stat still reports frame offset 232. The standalone reply still reports 72 because its command starts at frame offset zero. |
| Add the remaining 16 bytes to `FileAllInformation`, including an empty name | The production response remains 84 bytes. The trial returned 100. |
| Add eight-byte ERROR bodies to skipped related commands | Skipped replies remain 64-byte headers. The first failed CREATE already has its normal error body. |

The recent standalone metadata change `29a2b31` fixes the Unix SET_INFO status when a file replaces an open file's former parent directory. `03c57e4` changes the managed client's SRVSVC continuation handling. The server-side buffer work in `ca8fd93` concerns directory pages and notifications. The live results confirm the trial's four behaviors still differ from production. [Standalone metadata fixture](../../../tests/Smb.Server.Tests/Reference/README.md#standalone-ntlmv2-file-and-filesystem-information) · [Compound parser fixture](../../../tests/Smb.Server.Tests/Reference/README.md#successful-related-file-compounds) · [Buffer fixture](../../../tests/Smb.Server.Tests/CodecBufferTests.cs)

## Reproduction

Use the prior [libsmb2 matrix recipe](libsmb2-file-operations-bc01904.md#reproduction) and the [smbclient NTLMv2 recipe](smbclient-bc01904.md#reproduction) with the Release host from `ca8fd93`. For `smbclient`, add separate `ls roundtrip-long-name.bin` and `rename roundtrip-long-name.bin roundtrip-renamed.bin` calls before deletion. Delete the renamed path after successful rename and compare the bytes of each completed transfer. Run Samba as a standalone server with signing required and require encryption on its encrypted test share. Check that the signed captures contain signed file commands and the encrypted captures contain transforms in both directions.
