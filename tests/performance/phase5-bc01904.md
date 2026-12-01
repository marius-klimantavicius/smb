# SMB performance and resource verification at `bc01904`

The candidate was `bc019045ffb8463a14fbfa463bc6878396ba8a7d`. The prior managed control was `0cd490bb47b7e583ce56349e00501523975775e9`, the last full performance snapshot. Both were clean Release builds with .NET SDK 10.0.114 and runtime 10.0.14. Go server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` was built with Go 1.26.0. The common transfer driver used go-smb2 `82da9adcf15307deb147fbe4a0732d0e0b657e2c` with Go 1.22.2. [Per-trial output](Results/phase5-bc01904.txt)

## Allocation, copies, and teardown

Five fresh runs of the managed framing fixture met every published budget. The managed counter includes both ends of a pipe with a 64 KiB pause and 32 KiB resume threshold. The paired Go `net.Pipe` fixture reused its receive slice and reported 0 B/frame for all 15 trials across the three sizes. The 256 B CMAC sign and verify result of 0 B/op against a 64 B/op cap carries forward from the unchanged cryptography and component harness. [Prior component and framing evidence](phase5-0cd490b.md#allocation-copies-and-teardown)

| Managed frame size | Default token B/frame, median (range) | Budget | Caller token B/frame, median (range) | Budget |
| --- | ---: | ---: | ---: | ---: |
| 256 B | 64.0 | ≤96 | 224.0 | ≤256 |
| 4 KiB | 64.0 | ≤96 | 224.0 | ≤256 |
| 128 KiB | 579.7 (512.1–678.0) | ≤768 | 960.1 | ≤1,152 |

The supplied-stream fixture observed two writes and zero copied payload bytes at both 256 B and 128 KiB. Two coalesced pipe frames borrowed all 768 B, while the fragmented 4 KiB frame copied 4,096 B into its assembly buffer. These counts match the expected stream callback and pipe ownership behavior. The unchanged transport source retains the earlier socket handoff measurements. [Direct-TCP stream and socket evidence](../Smb.Transport.Tests/Reference/README.md#receive-calls-on-a-caller-owned-socket)

Each of the 20 standard managed batches loaded 33 additional sockets and 12 VFS handles. Every batch drained both counts to zero, and all 29 tracked objects per batch became unreachable. Drained managed heap deltas ranged from −534,784 to −162,864 B against a warmed baseline and a +1 MiB budget. Separately, the probe-enabled build released all 560 sampled read tasks and 320 notification records at their expected stages across 20 batches. After the first teardown step, each batch had zero VFS handles and either one extra listener socket after client disconnect or 16 extra client sockets after server dispose. All 20 subsequently drained to baseline.

Four Linux disk lifecycle batches passed per server. They exercised 16 sessions with four idle connections, four fragmented 96 KiB writes and eight delivered and replaced directory notifications per batch. All loaded samples showed 17 additional sockets and 12 share descriptors. Both servers returned to their baseline descriptor counts. Go's post-stop heap delta was −34,160 to +21,600 B and its RSS delta was −860 to +112 KiB. The candidate's post-stop heap delta was −488 to +912 B and its RSS delta was +988 to +2,268 KiB. All four pinned Go lifecycle and notification tests and the managed server, transport, VFS and offline client suites passed.

## Signed transfers

All 126 timed SMB 3.0.2 invocations and 36 signed wire probes passed in the main window. Six repeat trials per variant focused on the three signed 4 KiB cases, with all 54 timings and 36 additional wire probes passing. The table combines the two windows for 4 KiB. The two references have their own matched subsets.

| 4 KiB workload | Go pairs | Candidate / Go MiB/s | Candidate / Go p99 µs | Managed pairs | Candidate / prior managed MiB/s | Candidate / prior managed p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Read | 7 / 12 | 272.9 / 319.4 | 114.9 / 94.9 | 5 / 12 | 272.9 / 269.3 | 114.9 / 118.8 |
| Write | 9 / 12 | 273.9 / 304.2 | 118.3 / 98.5 | 7 / 12 | 273.9 / 269.6 | 118.3 / 120.2 |
| Mixed | 7 / 12 | 297.8 / 305.3 | 112.8 / 99.7 | 5 / 12 | 297.8 / 293.9 | 111.7 / 114.3 |

The candidate's 4 KiB p99 was higher than Go in 22 of 23 lower-contention pairs. Median paired differences were +23.1 µs read (range +8.2 to +32.0), +20.9 µs write (−41.4 to +51.4), and +14.7 µs mixed (+6.6 to +19.6). In the prior managed comparison, median paired differences were +0.0 µs read (−8.4 to +6.4), −2.7 µs write (−15.5 to +26.2), and +0.6 µs mixed (−7.8 to +6.3). All three crossed zero, so a change in small signed p99 from the prior managed candidate remains inconclusive.

The signed 1 MiB candidate led Go in throughput and p99 in all nine lower-contention pairs across reads, writes and mixed I/O. Median paired throughput ratios were 1.404×, 1.144× and 1.188× respectively. Median paired p99 ratios were 0.717×, 0.813× and 0.911×. Each of those three p99 comparisons with the prior managed build had differences in both directions. At 64 KiB mixed, the candidate reached 1.185× Go throughput and 0.954× Go p99 by median paired ratio over five lower-contention pairs.

## Encrypted transfers

All 126 timed SMB 3.0.2 invocations and 36 AES-128-CCM wire probes passed. The two SMB 3.1.1 probes used pinned Go and the candidate. Both completed SESSION_SETUP with encryption required (flags `0x0004`) and returned EOF to the pinned client on its first encrypted TREE_CONNECT. The benchmark therefore covers encrypted file I/O at SMB 3.0.2.

Each rate and latency cell shows the two variant medians on the lower-contention pairs. Rates are in MiB/s and p99 values are in µs. The managed comparison uses its own matched subset.

| Workload | Go pairs | Candidate / Go MiB/s | Candidate / Go p99 µs | Managed pairs | Candidate / prior managed MiB/s | Candidate / prior managed p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 KiB read | 5 / 6 | 219.6 / 251.5 | 159.0 / 130.1 | 5 / 6 | 219.6 / 219.7 | 159.0 / 156.9 |
| 4 KiB write | 6 / 6 | 224.8 / 235.3 | 156.4 / 132.7 | 6 / 6 | 224.8 / 222.0 | 156.4 / 149.5 |
| 4 KiB mixed | 5 / 6 | 227.3 / 234.6 | 156.3 / 139.9 | 4 / 6 | 228.1 / 232.1 | 154.7 / 152.6 |
| 64 KiB mixed | 6 / 6 | 767.9 / 565.1 | 652.2 / 726.4 | 6 / 6 | 767.9 / 773.2 | 652.2 / 661.1 |
| 1 MiB read | 6 / 6 | 941.2 / 602.6 | 6,951.5 / 11,064.6 | 6 / 6 | 941.2 / 945.1 | 6,951.5 / 7,276.7 |
| 1 MiB write | 6 / 6 | 948.1 / 622.8 | 6,262.2 / 9,564.3 | 6 / 6 | 948.1 / 906.9 | 6,262.2 / 6,577.9 |
| 1 MiB mixed | 6 / 6 | 954.1 / 618.8 | 8,318.2 / 10,602.0 | 5 / 6 | 956.4 / 926.7 | 8,450.3 / 8,745.0 |

At 1 MiB the candidate led Go on throughput and p99 in all 18 lower-contention pairs. Median paired throughput ratios were 1.613× read, 1.514× write and 1.506× mixed. Median paired p99 ratios were 0.619×, 0.657× and 0.757× respectively. Go retained the 4 KiB p99 lead in all 16 lower-contention pairs. The candidate's paired p99 disadvantage there was 12% to 23% by median workload ratio.

Relative to the prior managed build, the encrypted 1 MiB p99 median ratios were 0.963× read, 0.970× write and 0.921× mixed. Each crossed 1.00× across individual pairs. The 4 KiB read p99 was higher in all five lower-contention managed pairs, with a median paired increase of 1.4 µs and a range of 0.9–11.8 µs. The size of any managed-to-managed p99 change remains inconclusive given the spread.

## Fresh-file disk cycles

All 36 timed runs passed. Four signed sessions each performed 1,024 CREATE, 4 KiB WRITE and CLOSE cycles. The `FILE_OVERWRITE_IF` case verified the complete data after CLOSE. The exclusive `FILE_CREATE` case verified a denied WRITE and an empty file after CLOSE. Both cases removed each file after verification.

| Cycle | Go pairs | Candidate / Go cycles/s | Candidate / Go p99 µs | Managed pairs | Candidate / prior managed cycles/s | Candidate / prior managed p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `FILE_OVERWRITE_IF`, successful WRITE | 5 / 6 | 9,064 / 23,691 | 712.2 / 256.0 | 5 / 6 | 9,064 / 9,152 | 712.2 / 686.4 |
| `FILE_CREATE`, denied WRITE | 5 / 6 | 14,422 / 24,933 | 449.8 / 255.9 | 6 / 6 | 14,406 / 13,989 | 450.8 / 462.9 |

Go led both cycles in every lower-contention pair. Median paired candidate throughput was 0.385× and 0.578× Go, respectively. The prior managed comparison yielded median paired throughput ratios of 0.989× and 1.009×, and median paired p99 ratios of 1.019× and 0.994×. Both managed p99 comparisons crossed 1.00× across individual pairs. The timed cases cover Linux ext4 and leave `FILE_SUPERSEDE` timings open.

## Method

The Ryzen 9 7950X host ran Linux 6.8.0-138-generic x86-64. Benchmark processes inherited CPUs 8–15, eight physical cores sharing an L3 cache. Their SMT siblings were CPUs 24–31. The local benchmark windows ran serially, with fresh ext4 shares and OS-assigned loopback ports. The host could schedule unrelated work on all 32 logical CPUs. One-second `mpstat` monitoring ran on CPU 1. The process cgroup and its parents allowed unlimited CPU time.

The pair runner used all six permutations of the Go, managed control and candidate hosts. It started a new process and share for each variant. The driver ran four NTLMv2 sessions with one request in flight per connection. Each trial warmed up with a separate driver process. The timer excludes session setup and post-write verification. Every timed read validated its payload, and the driver read back every timed write. The signed and encrypted probes separately checked READ and WRITE in both directions before timing. Mixed I/O alternates WRITE and READ at offset zero. Each 4 KiB read or write trial timed 16,384 requests and each 4 KiB mixed trial timed 32,768. The 1 MiB read and write trials timed 512 requests each, and the 1 MiB mixed p99 is the third-slowest of 280 requests.

The runner started a measured invocation after a one-second sample with at most 20% host non-idle, 15% on the assigned CPUs and 10% on their SMT siblings, waiting up to 12 seconds and retaining every attempt. A lower-contention pair required both invocations to meet those start limits and average at most 30% host and 15% SMT-sibling non-idle across the whole driver invocation. These samples include setup and verification. Non-idle includes I/O wait, and assigned-CPU activity includes the driver and server.

### Host contention

One-second samples below include the full window, including quiet waits, warmups, and resource-fixture builds. Each cell gives median and range in percent. The per-trial output contains the separate samples used to qualify paired timings. The scoped cgroup and its parents reported zero throttles before and after the run.

| Window | Samples | Host non-idle | CPUs 8–15 non-idle | SMT sibling non-idle |
| --- | ---: | ---: | ---: | ---: |
| Signed transfers | 526 | 22.6 (2.3–89.8) | 21.3 (1.2–88.3) | 11.9 (0.3–91.4) |
| Encrypted transfers | 367 | 8.8 (0.8–93.9) | 18.7 (0.5–93.3) | 1.8 (0.0–92.0) |
| Fresh-file cycles | 98 | 8.9 (1.1–39.3) | 20.9 (1.4–67.2) | 1.0 (0.3–30.2) |
| Allocation, copies and teardown | 112 | 9.2 (2.7–35.3) | 7.7 (0.9–31.2) | 2.7 (0.4–32.0) |
| Focused signed 4 KiB repeat | 121 | 13.7 (2.2–44.4) | 19.7 (0.9–63.8) | 2.9 (0.2–45.1) |

## Reproduce

Build the same pinned Go binaries and managed hosts using the [previous reproduction steps](phase5-0cd490b.md#reproduce), with `bc01904` and `0cd490b` as the candidate and control. Use the same `cpus` selection for the transfer and disk groups.

```sh
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" --mode signed
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" --mode encrypted --probe-311
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" --mode signed --group disk
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" --mode signed \
    --first-trial 7 --case read:4096 --case write:4096 --case mixed:4096
taskset -c "$cpus" tests/performance/run-lifecycle.sh "$go_server" bc01904
```

Run the standard and probe-enabled Release lifecycle fixtures in five fresh processes each and the Release transport fixture with `--measure-copies`. Alternate the standard builds with five runs of the pinned Go framing fixture. [Resource measurement commands](README.md#framing-and-connection-lifecycle)
