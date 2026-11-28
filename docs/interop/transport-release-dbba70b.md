# SMB transport release verification at `dbba70b`

The candidate was `dbba70b045e21b585f32d371a8c0c95352694563`. Linux used .NET SDK 10.0.114 and runtime 10.0.14. The Windows managed probes used self-contained `win-x64` builds with the same runtime. The source exports came from the candidate commit. The later Dialer ownership change has its own verification. [Dial transport evidence](../../tests/Smb.Client.Tests/README.md#dial-transport-ownership)

## Native Windows file service

| Server Core x64 client | Native share | Tested client revision | Result |
| --- | --- | --- | --- |
| Windows Server 2022 Datacenter Evaluation 20348.587 stock redirector | Server 2025 NTFS | Windows build 20348.587 | Signed, unencrypted SMB 3.1.1. Copied, flushed, reopened, verified and deleted 65,537 bytes. |
| Windows Server 2025 Standard Evaluation 26100.32230 stock redirector | Server 2022 NTFS | Windows build 26100.32230 | Signed, unencrypted SMB 3.1.1. Copied, flushed, reopened, verified and deleted 65,537 bytes. |
| Managed client on Server 2022 and 2025 | Native NTFS share on each guest | `dbba70b` | Signed, unencrypted SMB 3.1.1. All four copy cases passed on both guests. The client, client consumer and transport Release executables also exited zero on both. |

The stock runs used `New-SmbMapping -RequireIntegrity $true -Persistent $false` and a temporary local account on each peer. The observer confirmed signed CREATE, WRITE, FLUSH and READ requests and replies. In both directions the stock readback had SHA-256 `5ea07e7659785552529c03843e59b785822a318d92800a44ed2aa1dc4df61400`. The first fixture encoded the account separator twice. After correcting the account name, the 2025 redirector passed and the reverse route hit the 2025 guest's SSH forwarding restriction before SMB. A private loopback QEMU forward reached TCP 445 directly on Server 2025, and both stock runs passed. Both shares were empty after cleanup. Client and server SMB configuration snapshots matched before and after. The private guests shut down and their overlays and firmware copies were removed. [Overlay procedure](windows-native.md#reproduce-the-recheck)

The managed probe required signing and used the same kind of temporary local NTLM account and a native SMB share on each guest. Each operation copied the same 65,537-byte source into a destination with a three-byte prefix. It checked destination contents through SMB and on NTFS, required signed copy requests and verified offsets before closing the handles. Each result contained 65,540 bytes with SHA-256 `2ee6f74f99c2430ef290163775d832c0d5adbfa75930794a44ab59145e05b42b`.

| Copy | Dispatch between copy entry and flush | Source position | Destination position |
| --- | --- | ---: | ---: |
| Destination-side `ReadFromAsync` from a `DirFS` source | Two READ requests including EOF, one WRITE, zero resume keys and zero COPYCHUNK calls | 65,537 | 65,540 |
| Source-side `WriteToAsync` from a `DirFS` source | One resume key and one COPYCHUNK, zero READ or WRITE requests | 65,537 | 3 |
| `CopyToAsync` from a `DirFS` source | One resume key and one COPYCHUNK, zero READ or WRITE requests | 65,537 | 3 |
| Destination-side `ReadFromAsync` from a direct share source | One resume key and one COPYCHUNK, zero READ or WRITE requests | 65,537 | 3 |

The directory adapter opens read-only handles. The scripted managed and pinned Go suites cover the destination direction with a rejected WRITE and check the reported count and both offsets. The native probe removed the sources and all destinations, unmounted, logged off and verified an empty backing directory. [Managed and Go copy fixtures](../../tests/Smb.Client.Tests/README.md#standalone-file-io-results)

## Shared upstream blocks

The stock-client comparisons against the project hosts retain the `bc019045ffb8463a14fbfa463bc6878396ba8a7d` runtime evidence with pinned Go server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` as the shared reference. The Windows report's test build also included notification fixture correction `0ff329ed0a258dde7b4be3de51a1c69126895e54`.

| Client and fixture | Last observed stage on each project host | Stages still open |
| --- | --- | --- |
| Windows 2022 and 2025 stock redirectors to `bc01904` and pinned Go | TCP connected. The SMB1-format `SMB_COM_NEGOTIATE` carrying SMB2 offers went unanswered on all eight fresh or Samba-primed attempts. Windows reported 121 on Server 2022 and 64 on Server 2025. | Completed dialect negotiation, SESSION_SETUP, signed tree and file service. All six Samba 4.22.10 controls completed signed NTLM, tree and file operations. [Windows redirector report](windows-release-bc01904.md#windows-redirector) |
| Linux kernel `6.8.0-138-generic`, CIFS 2.47 and `mount.cifs` 7.0 to `bc01904` and pinned Go | SMB 3.0.2 NEGOTIATE succeeded. Both hosts returned `STATUS_MORE_PROCESSING_REQUIRED` with a wrapped Type 2 challenge to the kernel's raw Type 1. Both signed and encrypted profiles stopped before NTLMSSP AUTHENTICATE with exit 32, errno 22 and `blob signature incorrect`. | NTLM proof and password validation, session completion, tree connect and kernel file I/O on either host. Samba 4.19.5 completed signed and encrypted file service and verified all 2,097,152 bytes. [Kernel result and controls](Linux/kernel-cifs.md#matched-protection-at-bc01904) |

From `bc01904` through `dbba70b`, Direct-TCP, the SMB2 header dispatcher, SESSION_SETUP and the NTLM acceptor stayed unchanged. The wire NEGOTIATE edit changes SMB 3.1.1 negotiate-context storage. The Windows wrapper stops before the SMB2 body parser and the CIFS fixture offers SMB 3.0.2. Server edits in this range also affect share registration, directory replies, notifications, local copy paths and standalone pipe results. Those paths follow the early failures described above. The native project-host probes were skipped on that source evidence. [Server frame dispatcher](../../src/Smb.Server/ServerConnection.cs) · [Negotiation and session setup](../../src/Smb.Server/ServerCommands.cs) · [Negotiate context parser](../../src/Smb.Wire/Negotiate.cs)

## Linux allocation and lifecycle

`ca8fd937f0410c0355223f5fbc955599ad487e0b`, the previous integrated server codec and buffer checkpoint, was rebuilt as the managed control. The last full recorded resource and transfer snapshot remains `bc01904`. The candidate and control each ran the Release fixtures in five independent standard processes and five probe-enabled processes on CPUs 8–15. The Go transport and lifecycle binaries used Go 1.26.0 and server `d07dc723`. [Previous performance snapshot](../../tests/performance/phase5-bc01904.md) · [Lifecycle method](../../tests/performance/README.md#framing-and-connection-lifecycle)

| Allocation | `ca8fd93` median (range), B/frame | `dbba70b` median (range), B/frame | Budget |
| --- | ---: | ---: | ---: |
| 256 B or 4 KiB, default token | 64.0 | 64.0 | 96 |
| 256 B or 4 KiB, caller token | 224.0 | 224.0 | 256 |
| 128 KiB, default token | 547.2 (512.1–613.3) | 613.3 (514.1–647.3) | 768 |
| 128 KiB, caller token | 960.1 (960.1–1,025.6) | 960.1 | 1,152 |

The pinned Go fixture measured 0 B/frame in each of its 15 trials. The `dbba70b` component run measured 0 B/op for 256-byte CMAC sign and verify against the 64 B/op budget. Both managed builds copied zero payload bytes in two stream writes at 256 B and 128 KiB, borrowed the full 768 B for two coalesced frames, and copied 4,096 B for the fragmented frame. [Copy fixture and budgets](../../tests/performance/README.md#buffer-copies-and-budgets)

All 20 standard batches per managed revision drained 33 additional sockets and 12 VFS handles to zero. All 29 tracked fixtures per batch became unreachable. Drained heap changes relative to the warmed baseline were −534,384 to −155,144 B at `ca8fd93` and −526,528 to −230,520 B at `dbba70b`, within the +1 MiB budget. In the 20 instrumented batches per revision, all 560 read tasks and 320 notification records became unreachable at the expected stage. The first teardown step left zero VFS handles and either one listener socket after client disconnect or 16 client sockets after server disposal. All batches later drained to baseline.

The separate paired disk fixture passed four measured batches per managed revision and their four paired Go batches. Each batch loaded 17 additional server sockets and 12 share descriptors. All returned to zero after stop. Managed post-stop heap and RSS deltas were −96 to +2,584 B and +1,916 to +2,436 KiB at `ca8fd93`, and +66,160 to +79,840 B and +488 to +2,072 KiB at `dbba70b`. The Go controls spanned −40,688 to +18,480 B and −1,152 to −104 KiB across both sets. These are warmed-process measurements of retained runtime and fixture memory. The four pinned Go lifecycle and notification checks passed. [Disk lifecycle method](../../tests/performance/README.md#paired-lifecycle-comparison)

## Linux functional checks

All nine SMB Release executables passed at `dbba70b`. The managed client also passed ordinary signed file creation, write and byte-verified readback, metadata, cleanup, tree disconnect and logoff with Samba 4.19.5-Ubuntu on all five dialects from 2.0.2 through 3.1.1. The isolated NTLM fixture required signing. Its share was empty after the run. The pinned Go client `82da9adcf15307deb147fbe4a0732d0e0b657e2c` passed all five DirFS dispatch subtests with Go 1.26.0 using the candidate's scripted peer fixture. [Managed signed suite](../../tests/Smb.Client.Tests/ClientTests.cs) · [Pinned Go dispatch fixture](../../tests/Smb.Client.Tests/Reference/dirfs-copy_test.go)

## Linux signed transfer timing

All 126 timed invocations and 36 wire probes passed. The common Go 1.22.2 driver used go-smb2 `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. The three hosts were `dbba70b`, managed control `ca8fd93`, and pinned Go server `d07dc723` built with Go 1.26.0. Each trial used four NTLMv2 sessions over loopback, one request in flight per session, a fresh ext4 share and a separate warmup. Each read verified its contents and each write received a byte-verified readback. The probes checked signed SMB 3.0.2 READ and WRITE requests and replies at 4 KiB and 1 MiB. [Measured cases and runner](../../tests/performance/run-phase5-pairs.py)

The six trials used all orders of the three hosts. The runner was pinned to CPUs 8–15 on the Ryzen 9 7950X. The table shows candidate and reference medians on that comparison's own lower-contention pairs. Each paired invocation qualified with at most 20% host, 15% assigned CPU and 10% SMT sibling non-idle before timing, then at most 30% host and 15% SMT sibling non-idle during the driver invocation. The raw log includes all trials.

| Signed workload | Managed pairs | `dbba70b` / `ca8fd93` MiB/s | `dbba70b` / `ca8fd93` p99 µs | Go pairs | `dbba70b` / Go MiB/s | `dbba70b` / Go p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 KiB read | 6/6 | 277.6 / 279.4 | 115.1 / 115.6 | 4/6 | 285.1 / 334.5 | 111.6 / 88.9 |
| 4 KiB write | 5/6 | 284.1 / 278.7 | 110.9 / 116.8 | 5/6 | 284.1 / 296.6 | 110.9 / 100.6 |
| 4 KiB mixed | 5/6 | 301.1 / 304.9 | 111.2 / 111.2 | 5/6 | 301.1 / 311.2 | 111.2 / 95.7 |
| 64 KiB mixed | 4/6 | 1,115.7 / 1,122.8 | 429.8 / 424.2 | 4/6 | 1,115.7 / 949.7 | 429.8 / 455.2 |
| 1 MiB read | 6/6 | 1,495.8 / 1,488.8 | 4,097.3 / 4,158.1 | 6/6 | 1,495.8 / 1,089.2 | 4,097.3 / 5,992.7 |
| 1 MiB write | 4/6 | 1,180.4 / 1,193.1 | 4,937.8 / 5,013.7 | 3/6 | 1,178.4 / 1,041.6 | 4,724.0 / 5,698.6 |
| 1 MiB mixed | 3/6 | 1,333.0 / 1,306.2 | 5,648.6 / 5,567.6 | 6/6 | 1,327.2 / 1,102.3 | 5,669.9 / 6,285.0 |

Median paired candidate/control ratios were 0.980–1.026 for throughput and 0.940–1.017 for p99 across workloads. For every workload, the individual paired ratios fell on both sides of 1.00 for both metrics, leaving the direction of change from `ca8fd93` inconclusive. The comparison with Go reproduced the earlier pattern at `bc01904`. Go had lower 4 KiB p99 in all 14 qualifying pairs, and the managed candidate had higher 1 MiB throughput in all 15 qualifying pairs. [Earlier resource and timing comparison](../../tests/performance/phase5-bc01904.md)

Use the [Phase 5 build procedure](../../tests/performance/phase5-0cd490b.md#reproduce) with the two managed revisions above and run the signed transfer group.

```sh
taskset -c 8-15 python3 -u tests/performance/run-phase5-pairs.py "$work" --mode signed
```

Local evidence is under `artifacts/verification/transport-dbba70b`. The successful managed Windows output is in `windows/windows-run.log`. The corrected stock Windows run and its SMB headers are in `windows/windows-direct.log` and `windows/stock-wire-direct.log`. Linux timings and resources are in `perf/signed.log` and `perf/resources.log`. `revisions.txt` records the source pins, host environment and binary hashes.
