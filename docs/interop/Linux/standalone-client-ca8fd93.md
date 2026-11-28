# Authenticated SMB and signed Samba at `ca8fd93`

On 2026-11-26 the live and saved-capture verifiers matched all 98 authenticated cases and all 54 handshake audits. All 36 Samba matrix cases completed through LOGOFF. The signed Samba path replay matched all 23 recorded results, and the focused signed file profile passed all five dialects.

| Component | Tested revision or version |
| --- | --- |
| Managed client and host | `ca8fd937f0410c0355223f5fbc955599ad487e0b`, .NET SDK 10.0.114 and runtime 10.0.14 |
| Recorded matrix baseline | `47257f238280465c38d0018cb962e537bd5bebb5` |
| Fresh managed path and file comparison | `c74be482aa031640210182c4eda0cd9ea0acb529` |
| Go client | go-smb2 v1.1.0, `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, Go 1.22.2 |
| Go host | `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, Go 1.26.0 |
| Samba | `4.22.10-r0`, Alpine image `sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2`, Podman 3.4.2 |
| Execution host | Linux x86-64, kernel 6.8.0-138-generic, ext4, Python 3.12.3 |

The fixtures used synthetic accounts, NTLMv2, and Direct TCP over IPv4 loopback. The matrix built the managed host and a consumer of the Release packages from the archived candidate. The path and file checks used separate disposable Samba shares with encryption disabled. [Pinned sources and archive hashes](../../upstream-baseline.md#source-integrity)

## Authenticated dialect matrix

| Host | Completed through LOGOFF | SESSION_SETUP signature error | TREE_CONNECT signature error | TREE_CONNECT EOF | LOGOFF signature error |
| --- | ---: | ---: | ---: | ---: | ---: |
| Pinned Go | 4 | 7 | 6 | 1 | 8 |
| Managed | 16 | 10 | 9 | 1 | 0 |
| Samba | 36 | 0 | 0 | 0 | 0 |
| Total | 56 | 17 | 15 | 2 | 8 |

All 64 cases that reached READ verified the 12-byte payload. The eight LOGOFF errors followed successful delete and tree disconnect. All 98 shares ended empty. The candidate matched the saved baseline on case identity, completed stages, first error, byte count and hash, wire counts, and share contents. On the project hosts at SMB 2.0.2, 2.1 and 3.1.1, the managed client still rejects the final SESSION_SETUP signature. The pinned client reaches TREE_CONNECT and encounters the signing or encryption mismatch there. The managed example still issues one additional QUERY_INFO for file length before copying to its destination stream. [Baseline criteria and handshake analysis](../../../tests/Smb.Client.Tests/Reference/dialect-matrix.md)

```sh
revision=ca8fd937f0410c0355223f5fbc955599ad487e0b
capture=$(mktemp -d)
runner=tests/Smb.Client.Tests/Reference/run-client-example.py
python3 "$runner" --matrix "$capture/matrix" --verify --handshake-audit --managed-revision "$revision"
python3 "$runner" --verify-capture "$capture/matrix/dialect-matrix.json"
```

The saved matrix JSON had SHA-256 `de930b38df29a51c7c65ac7ffc65ac4fde9c7f8cc3f1d493dcef931f85e05314`.

## Samba path and file workflows

The existing path probes repeated 10 renames, seven readlinks and six symlink creates over signed SMB 3.0.2. Each replay started with the same seed files owned by the fixture account. The pinned Go client and both managed revisions returned the same 23 results, including the normalized paths and error causes. Cross-directory moves preserved bytes, collisions preserved both files, and reading the moved link returned `STATUS_NOT_A_REPARSE_POINT`. Samba kept the reparse data and cleared the moved file's DOS reparse-point attribute. The three runs matched in command and status counts, final paths, modes, file hashes, DOS attributes and reparse data. All three disconnected and logged off with signing. [Recorded path comparison](../../../tests/Smb.Client.Tests/README.md#rename-readlink-and-symlink-on-samba)

The packaged candidate and pinned Go also reproduced the 13 recorded recursive mkdir and remove traces on the existing Samba 4.19.5-Ubuntu fixture at SMB 3.0. Results, command statuses and disk changes matched the checked-in trace with optional or mandatory server signing. [Recursive operation trace](../../../tests/Smb.Client.Tests/Reference/recursive-operations-samba.txt)

With mandatory signing, `samba-signing` read back the six-byte payload, checked handle metadata, removed the file, disconnected and logged off on all five dialects at both managed revisions. Samba sent unsigned interim `STATUS_PENDING` for FLUSH and CLOSE, followed by signed success replies. The focused profile accepts the FLUSH signing error and retries removal after a sharing violation. Its shares ended empty. [Signed interop profile](../../../tests/Smb.Client.Tests/ClientTests.cs)

The broader `samba` profile, explicitly requiring signing at SMB 3.0.2, wrote 2,097,189 bytes, verified eight positional read slices, and checked handle metadata. At both managed revisions it ended during removal with `STATUS_SHARING_VIOLATION` (`0xc0000043`) after the same unsigned FLUSH and CLOSE interim replies. Each run left one file with SHA-256 `8c395e64c4d08ccff280b912d32b35f969be6c78db7afb2d1f4e14a506a9e9ec`. The pinned Go suite at SMB 3.0.2 with mandatory signing passed 34 of 35 cases and left the share empty. `TestListSharenames` rejected an unsigned interim IOCTL with `invalid response error: signing required`, consistent with the recorded SRVSVC signing behavior. [Earlier managed signing outcome](README.md#samba-ad-file-service-as-the-target) · [SRVSVC comparison](../../go-smb2-internal-accounting.md#reproducible-differences)

With optional signing, the broader managed workflow passed all five dialects at 128 credits and at one credit for both managed revisions. All 20 runs used signed file I/O, completed signed LOGOFF and left their shares empty. The pinned Go suite on SMB 3.0.2 passed all 35 tests at 128 credits and left its share empty. At one credit it reproduced the eight recorded `STATUS_INVALID_PARAMETER` failures across directory queries, file information and GET_REPARSE_POINT. Its 27 passing tests and eight failures left 43 entries across seven test directories. Both tested managed revisions capped the request windows to the one-credit grant by default and completed their corresponding operations. [Managed workflow baseline](standalone-client-0cd490b.md#five-dialects-and-two-credit-limits) · [One-credit Go baseline](../../../tests/Smb.Client.Tests/README.md#peer-granted-credit-limits)

The sole wire count difference in the 20 optional-signing runs was an extra unsigned interim IOCTL on the first SMB 2.0.2 connection at 128 credits. Reversing the revision order on a fresh Samba instance put the interim reply on the baseline connection. Both revisions completed in each order.

For the managed replay, run `dotnet run --project tests/Smb.Client.Tests -c Release -- interop` against a loopback Samba export. Set `SMB_CLIENT_PROFILE=samba-signing` for the focused run and `SMB_CLIENT_PROFILE=samba` for the broader run. Use writable `tmp` and read-only `tmp2` for the broader runner. Set `SMB_CLIENT_SIGNING=1` and `SMB_CLIENT_DIALECTS=Smb302` to reproduce the mandatory-signing bulk workflow. [Interop variables](../../../tests/Smb.Client.Tests/README.md#interoperability)

## Matched SMB 3.0.2 bulk cleanup replay

Pinned go-smb2 reproduced the sharing violation from the broader C# workflow. The deciding event was when Samba received the delete open relative to completion of the preceding CLOSE. C# deleted the file on its first connection in each process and reproduced the failure on its second connection. Go reproduced the failure on both connections in each process.

Both clients used Samba 4.22.10, NTLMv2, SMB 3.0.2, 128 client credits and the broad profile's exact 2,097,189-byte payload. The replay used one disposable writable share per signing policy. Each process ran the same sequence on two fresh authenticated connections with distinct filenames. There were three paired rounds per policy, with client order reversed in round two. The replay serialized the eight positional reads and continued through tree disconnect and logoff after recording any flush, close or removal error. It used the broad profile's `RemoveAll` cleanup with no added retries or delays. [Replay runner](../../../tests/Smb.Client.Tests/Reference/run-samba-cleanup.py)

| Stage | Mandatory signing, both clients | Optional signing, both clients |
| --- | --- | --- |
| Dial and mount | SMB 3.0.2, server mode `0x0003`, authenticated session, signed TREE_CONNECT success | SMB 3.0.2, server mode `0x0001`, authenticated session, signed TREE_CONNECT success |
| Create, write, positional read, seek and handle stat | All passed. Three WRITEs, eight matching 70,000-byte slices, local seek to offset zero, and QUERY_INFO reporting the expected size | All passed with the same I/O sequence |
| Flush | Unsigned `STATUS_PENDING` (`0x00000103`) followed by signed `STATUS_SUCCESS`. Both reported `signing required` | Same peer replies. Both completed after the signed final reply |
| Close | Unsigned `STATUS_PENDING` followed by signed `STATUS_SUCCESS`. Both reported `signing required` | Signed `STATUS_SUCCESS`, with both reporting success |
| Remove all | Early delete open returned `STATUS_SHARING_VIOLATION` (`0xc0000043`). After CLOSE completed, delete CREATE, SET_INFO and CLOSE all succeeded | All delete operations succeeded |
| Unmount and logoff | All passed with signed `STATUS_SUCCESS` for TREE_DISCONNECT and LOGOFF | All passed with signed `STATUS_SUCCESS` for TREE_DISCONNECT and LOGOFF |

The loopback observer recorded the interval between the original handle's signed final CLOSE reply and the delete CREATE request. The table reports how far before or after that reply each request was observed. The capture also includes client API duration for every stage and the status, signed flag and message ID of each peer reply. [Stage, wire and disk capture](samba-bulk-cleanup-ca8fd93.txt)

| Signing policy and process attempt | Go delete CREATE | C# delete CREATE | Final disk state |
| --- | --- | --- | --- |
| Mandatory, first connection | 3.141–3.891 ms before CLOSE | 1.215–2.910 ms after CLOSE | Go retained the file in all three runs. C# removed it in all three |
| Mandatory, second connection | 2.765–3.577 ms before CLOSE | 2.484–2.574 ms before CLOSE | Both retained the file in all six runs |
| Optional, first connection | 0.047–0.073 ms after CLOSE | 2.783–3.230 ms after CLOSE | All six runs left the share empty |
| Optional, second connection | 0.045–0.062 ms after CLOSE | 0.082–0.239 ms after CLOSE | All six runs left the share empty |

All nine retained files matched the original payload hash. In every failed removal the signed delete CREATE requested `DELETE` with `FILE_SHARE_DELETE` while the write handle was still open. The fallback metadata open confirmed a regular file, so `RemoveAll` returned the original sharing violation. Both receive paths apply signing checks before handling `STATUS_PENDING`. An unsigned interim reply under mandatory signing fails the operation and removes its outstanding request. The signed final reply then arrives with no waiting caller. [Go receive path](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/conn.go#L702-L752) · [Managed receive path](../../../src/Smb.Client/ClientConnection.cs#L444) · [Go removal fallback](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/all.go#L90-L110) · [Managed removal fallback](../../../src/Smb.Client/SmbShare.cs#L285)

```sh
capture=$(mktemp -d)
python3 tests/Smb.Client.Tests/Reference/run-samba-cleanup.py "$capture/trace.txt"
```
