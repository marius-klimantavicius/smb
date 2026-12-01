# Phase 5 performance verification at `7e6e63c`

The current managed snapshot was `7e6e63cc643c981dcb82a84632df52e942ea2d4d` and the managed baseline was `ef4969f688b15e4536988b8f0c69a05c2d2de836`. Both were built in Release with .NET SDK 10.0.114 and runtime 10.0.14. The reference server was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0. The shared transfer driver used `go-smb2` at `82da9adcf15307deb147fbe4a0732d0e0b657e2c` with Go 1.22.2. All sources came from clean Git snapshots.

[Per-trial measurements and wire observations](Results/phase5-7e6e63c.txt)

## Host and concurrent work

The host ran Linux 6.8.0-138-generic x86-64 on an AMD Ryzen 9 7950X. The runners and their children used CPUs 8–15, eight distinct physical cores on one L3 cache. CPUs 24–31 are their SMT siblings and remained available to other jobs. The effective cgroup CPU set was 0–31, with unlimited CPU quotas and zero observed throttled periods. The task's cgroup had weight 100, and its enclosing T3 app slice had weight 10. The effective memory ceiling was 129,862,758,400 bytes. The CPU policies used `amd-pstate-epp`, `powersave`, `balance_performance`, and 400–5,881 MHz limits. Disposable loopback shares were on ext4.

The monitors ran on CPU 2. `mpstat` sampled logical CPU activity every second and `pidstat` sampled process activity every two seconds. Concurrent work included compiler, test, and VM processes. The samples include benchmark work and show overlap with other jobs at host scale.

| Run | 1-minute load, start → end | Host non-idle %, median (range) | CPUs 8–15 non-idle %, median (range) | SMT siblings non-idle %, median (range) |
| --- | ---: | ---: | ---: | ---: |
| Framing, CMAC, and reachability | 11.19 → 9.28 | 24.1 (9.2–98.7) | 28.9 (3.1–98.9) | 18.5 (1.6–99.0) |
| Paired lifecycle | 9.28 → 10.54 | 25.1 (7.0–77.7) | 35.7 (3.0–73.4) | 12.8 (1.7–75.4) |
| First transfers | 10.54 → 15.16 | 23.0 (4.9–95.4) | 42.8 (13.8–98.0) | 10.6 (0.8–95.3) |
| 4 KiB repeat | 15.16 → 10.27 | 16.2 (5.8–98.8) | 50.1 (16.3–99.0) | 3.9 (0.5–98.1) |
| 64 KiB and 1 MiB repeat | 8.13 → 6.13 | 8.4 (3.8–84.1) | 22.0 (13.2–84.5) | 2.0 (0.0–82.8) |

Peak process samples in the first transfer window included `Rider.Backend` at 2,122%, `VBCSCompiler` at 646.5%, and `qemu-system-x86` at 266%, expressed as percentages of one logical CPU.

## Allocation, copies, and reachability

All five trials per managed snapshot met the published framing and CMAC budgets. Allocations below give the median and observed range in bytes per operation. Go's `net.Pipe` test recorded 0 B/frame at every size and reuses its receive slice. The managed test counts both endpoints of a pipe with 64 KiB pause and 32 KiB resume thresholds.

| Workload | Managed baseline | Current managed | Budget |
| --- | ---: | ---: | ---: |
| 256 B and 4 KiB, default token | 64.0 | 64.0 | ≤96 |
| 256 B and 4 KiB, caller token | 224.0 | 224.0 | ≤256 |
| 128 KiB, default token | 561.6 (530.9–597.3) | 563.7 (496.1–599.3) | ≤768 |
| 128 KiB, caller token | 944.1 (944.1–1,078.8) | 944.1 (944.1–1,045.2) | ≤1,152 |
| CMAC sign or verify, 256 B | 24.0 | 24.0 | ≤64 |

Go CMAC sign and verify each used 64 B in every run. Median sign and verify times were 0.294 and 0.302 µs for Go, 0.668 and 0.702 µs for the managed baseline, and 0.690 and 0.743 µs for the current build. At 128 KiB, both managed revisions had similar backpressured framing times. Median times with default and caller tokens were 16.36 and 12.28 µs in the baseline and 16.30 and 11.93 µs in the current build. The Go `net.Pipe` median was 3.17 µs. The two fixtures differ in buffer ownership and scheduling.

Both managed builds reproduced the copy counts. A 256-byte stream send copied all 256 bytes in one write. A 128 KiB stream send copied zero payload bytes in two writes. Coalesced receive frames leased all 768 payload bytes. The fragmented receive copied 4,096 bytes during two flushes.

In the 20 standard measured batches per managed revision, every batch opened 12 VFS handles and 33 additional socket descriptors. Every drain reached zero open handles, zero additional sockets, and zero of 29 reachable fixture objects. Current drained heap deltas were −532,776 to −55,128 B, compared with −525,464 to +93,856 B for the baseline. All were within the 1 MiB growth budget.

Five processes using the opt-in probe build covered 20 measured batches, ten in each teardown order. In each batch, 12 replaced read tasks and eight delivered notifications were unreachable while the connections remained open. The remaining 16 read tasks and eight pending notification records became unreachable after the first teardown step. All 560 distinct sampled read tasks and 320 notification records reached the expected collection point. The first teardown step left zero open VFS handles and either one listening socket after client-first teardown or 16 peer sockets after server-first teardown. Every fully drained batch returned to the warmed socket baseline.

The separate Go and current C# lifecycle comparison completed four paired 16-session batches. Each server loaded 12 share descriptors and 17 additional sockets. Both client-first pairs reached one additional listener socket and zero share descriptors before shutdown. Both server-first pairs observed EOF on all 16 clients. All stopped servers reached zero additional sockets and share descriptors. Post-shutdown heap changes were −28,472 to +12,448 B for Go and −8 to +539,016 B for C#. The four pinned Go disconnect, graceful shutdown, listener close, and notification tests also passed.

## Signed and encrypted transfers

All 144 SMB 3.0.2 wire probes passed. The signed probes verified signed READ and WRITE requests and replies. The encrypted probes verified AES-128-CCM transforms in both directions and exact readback. All three SMB 3.1.1 probes authenticated with session flags `0x0004`, then returned EOF during the first encrypted TREE_CONNECT before any file I/O.

Each row describes six trials per variant and reports median p99 with the full observed range. Throughput values are medians. Separate 4 KiB and 1 MiB trials had 16,384 and 512 measured requests. Mixed trials had 32,768, 4,096, and 280 measured requests at 4 KiB, 64 KiB, and 1 MiB. At 280 samples, p99 is the third-slowest request.

| Mode | Payload | I/O | Go p99 µs | Baseline p99 µs | Current p99 µs | MiB/s (Go / baseline / current) |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Signed | 4 KiB | read | 108.4 (101.6–167.0) | 158.0 (133.5–172.5) | 150.5 (144.0–158.9) | 275.4 / 224.1 / 222.5 |
| Signed | 4 KiB | write | 116.0 (103.0–284.8) | 134.1 (126.4–154.4) | 141.7 (136.5–160.8) | 259.0 / 243.2 / 235.2 |
| Signed | 1 MiB | read | 5,946.3 (5,145.8–13,594.6) | 4,297.9 (4,104.8–6,146.1) | 5,653.5 (3,951.4–23,108.0) | 1,040.8 / 1,438.4 / 1,382.4 |
| Signed | 1 MiB | write | 5,820.0 (5,506.8–6,914.1) | 5,596.8 (4,559.3–13,617.8) | 5,239.2 (5,027.5–27,027.4) | 1,000.8 / 1,120.1 / 1,134.0 |
| Encrypted | 4 KiB | read | 161.5 (130.7–1,254.1) | 193.4 (171.1–204.5) | 190.5 (176.4–1,538.3) | 202.2 / 179.8 / 178.6 |
| Encrypted | 4 KiB | write | 168.9 (133.2–1,496.5) | 177.1 (154.5–330.1) | 170.4 (158.3–698.5) | 201.1 / 194.4 / 198.2 |
| Encrypted | 1 MiB | read | 12,957.5 (10,543.1–32,369.1) | 8,684.1 (7,159.6–19,552.8) | 10,832.2 (7,366.5–39,865.3) | 516.5 / 737.1 / 726.2 |
| Encrypted | 1 MiB | write | 13,014.6 (10,235.0–56,388.6) | 7,695.0 (7,037.8–9,745.7) | 14,630.1 (6,895.1–34,918.2) | 517.0 / 727.4 / 637.0 |
| Signing required | 4 KiB | mixed | 91.5 (88.3–97.0) | 145.1 (134.6–175.3) | 145.6 (138.2–154.9) | 318.0 / 234.6 / 240.3 |
| Signing required | 64 KiB | mixed | 425.3 (392.6–453.1) | 466.4 (434.6–513.3) | 461.4 (447.0–471.8) | 990.5 / 1,038.8 / 1,032.3 |
| Signing required | 1 MiB | mixed | 6,105.9 (5,752.0–7,464.8) | 5,486.3 (4,543.9–6,882.1) | 6,011.4 (5,665.0–20,018.4) | 1,067.2 / 1,287.5 / 1,279.9 |
| Encrypted | 4 KiB | mixed | 141.5 (136.3–338.0) | 218.1 (202.9–225.9) | 221.6 (204.9–2,810.4) | 220.3 / 174.4 / 167.3 |
| Encrypted | 64 KiB | mixed | 812.3 (764.6–2,228.8) | 842.2 (768.5–958.0) | 843.2 (784.3–8,613.5) | 494.5 / 614.9 / 620.0 |
| Encrypted | 1 MiB | mixed | 13,362.2 (10,822.0–19,981.6) | 11,036.0 (10,113.4–15,136.0) | 11,303.2 (10,046.2–28,811.4) | 527.7 / 710.1 / 731.7 |

### Repeated 4 KiB latency gaps

The repeat used six fresh trials per variant. Each cell gives the median matched p99 difference in µs for current C# minus the reference, followed by the number of pairs with higher current C# p99.

| 4 KiB case | Go, first | Go, repeat | Managed baseline, first | Managed baseline, repeat |
| --- | ---: | ---: | ---: | ---: |
| Signed read | +37.1 (5/6) | +59.5 (6/6) | −6.2 (2/6) | −2.7 (2/6) |
| Signed write | +22.5 (4/6) | +35.1 (6/6) | +6.8 (6/6) | +1.7 (4/6) |
| Encrypted read | +48.7 (5/6) | +63.2 (6/6) | +0.1 (3/6) | +5.4 (4/6) |
| Encrypted write | +31.9 (4/6) | +33.0 (5/6) | +0.4 (3/6) | −1.2 (3/6) |
| Signing-required mixed | +55.4 (6/6) | +49.1 (6/6) | +2.4 (4/6) | +3.2 (4/6) |
| Encrypted mixed | +83.1 (6/6) | +51.2 (6/6) | +2.1 (3/6) | +2.8 (4/6) |

The established 4 KiB gap to Go persisted in both windows. It was strongest on mixed transfers, where p99 was higher in all 12 matched trials per mode. Median matched throughput against Go was 0.75× and 0.76× for signing-required mixed, and 0.75× and 0.81× for encrypted mixed. Current and baseline mixed throughput stayed within 3% by median matched ratio in both windows. Against the managed baseline, the clearest 4 KiB shift was signed writes, with higher p99 in ten of 12 pairs and median throughput ratios of 0.96× and 1.00×.

### Larger-payload follow-up

Three fresh trials per variant repeated all 64 KiB and 1 MiB cases. Across the six 1 MiB workloads in that window, current C# delivered 1.12–1.43× Go throughput by median matched ratio and had lower p99 in 17 of 18 pairs.

- **64 KiB signing-required mixed.** C# p99 was higher than Go in all nine pairs. The median matched gap was +42.7 µs initially and +40.4 µs on repeat. C# throughput was 1.04× Go in both windows. The encrypted 64 KiB p99 gap to Go moved from +38.9 to −12.5 µs.
- **1 MiB encrypted reads.** Compared with the managed baseline, current C# p99 was higher in six of nine pairs. The median matched increase was 1.80 ms initially and 1.01 ms on repeat. Matched throughput ratios were 0.95× and 0.90×. Against Go, current C# achieved 1.39× throughput in both windows.
- **1 MiB encrypted writes.** The median matched p99 increase over the managed baseline narrowed from 7.03 ms to 0.50 ms, with higher p99 in seven of nine pairs. The throughput ratio recovered from 0.86× to 1.01×. The repeat had lower current C# p99 than Go in all three pairs.
- **1 MiB signed read/write spikes.** The first window's trial 5 reached 23.11 ms read p99 and 27.03 ms write p99 on current C#. During those invocations, CPUs 8–15 reached 82.9% non-idle and `VBCSCompiler` reached 531% of one CPU. In fresh large-only trials, current p99 peaked at 4.50 ms for reads and 5.39 ms for writes. The median paired signed-read p99 increase over the managed baseline was 0.58 ms initially and 0.44 ms on repeat, with higher p99 in five of nine pairs.

## Reproduction

Set `cpus` to a list or range of logical CPUs available on the benchmark host. Run builds and measurements with `taskset -c "$cpus"`. Run the standard `--measure-lifecycle` executable five times per managed revision in fresh processes. Build `7e6e63c` separately with `-p:SmbLifecycleProbes=true` and run five more processes for task and notification reachability. Run `--measure-copies` in both standard builds. The Go framing test used `-benchtime=300ms -benchmem` and the runtime's default processor count for that affinity. The CMAC samples used five fresh processes per implementation, with Go `-test.cpu=1` and managed `DOTNET_TieredCompilation=0`. Run the paired lifecycle comparison at `7e6e63c`. [Framing and lifecycle commands](README.md#framing-and-connection-lifecycle) · [Paired lifecycle runner](run-lifecycle.sh)

For transfers, build the pinned client driver and Go examples and build `Smb.Host` at each managed revision. Enumerate all six permutations of Go, baseline, current for each group. The 4 KiB follow-up repeats the same cases in reverse permutation order. The 64 KiB and 1 MiB follow-up uses three orders per group, current/baseline/Go, Go/current/baseline, and baseline/Go/current. Start a fresh server and empty share for each variant within each group. Run a separate warmup driver process before each measured driver process. Use `-clients 4` and the following arguments, in the order listed for each group. The default signing policy uses the `ntlm-auth` host mode with no client security flag, required signing uses `ntlm-auth` with `-sign`, and required encryption uses `encrypted` with `-encrypt`. [Transfer runner and build commands](run-read-write.sh)

| Group | `-operation` | `-size` | Warmup `-count` | Measured `-count` |
| --- | --- | ---: | ---: | ---: |
| Separate | `read`, then `write` | 4096 | 512 | 4096 |
| Separate | `read`, then `write` | 1048576 | 16 | 128 |
| Mixed | `mixed` | 4096 | 512 | 4096 |
| Mixed | `mixed` | 65536 | 64 | 512 |
| Mixed | `mixed` | 1048576 | 8 | 35 |

Run wire probes before warmup with `-probe -size 4096` and `-probe -size 1048576`. For the separate SMB 3.1.1 encrypted check, use the Go 3.1.1 host or managed `encrypted --dialect 0311` with client `-encrypt -probe -dialect 0x0311 -size 4096`. [Go 3.1.1 fixture](Reference/encrypted_server_311.go)
