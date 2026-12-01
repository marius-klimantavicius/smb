# Phase 5 performance at `151cda4`

The managed candidate was `151cda444abda6c1d6c9f057146ff34ee5586d97`. The managed control was `e669d2a70188772559560d8d09066b06bf669788`, the parent of the small server socket frame batching change. Among the server, host, transport, authentication, wire, and cryptography projects, the only source change between the two is the batching threshold in `DirectTcpConnection`. The Go server was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` built with Go 1.26.0. Both servers used the same go-smb2 transfer driver at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, built with Go 1.22.2. Builds used clean snapshots and .NET Release SDK 10.0.114 and runtime 10.0.14. [Per-trial results](Results/phase5-151cda4.txt)

## Allocation, copies, and teardown

Five fresh managed processes ran the framing fixture with default and caller-supplied cancellation tokens. Each process measured 10,000 frames per token at 256 B and 4 KiB, and 2,000 at 128 KiB. C# counts both ends of a pipe with a 64 KiB pause and 32 KiB resume threshold. The paired Go `net.Pipe` runs reused a receive slice and reported 0 B/frame at all three sizes. The fixtures have different buffer ownership and scheduling. The component runner measured 256-byte CMAC sign and verify with Go `-test.cpu=1` and .NET tiering disabled.

| Managed measurement | Allocated B per operation, median (range) | Budget |
| --- | ---: | ---: |
| 256 B and 4 KiB frames, default token | 64.0 | ≤96 |
| 256 B and 4 KiB frames, supplied token | 224.0 | ≤256 |
| 128 KiB frame, default token | 561.6 (496.1–597.3) | ≤768 |
| 128 KiB frame, supplied token | 944.1 | ≤1,152 |
| 256 B CMAC sign and verify | 0.0 | ≤64 |

Managed CMAC sign and verify medians were 155.71 and 193.66 ns. Go medians were 288.2 and 295.1 ns, with 64 heap bytes and four allocations each in every trial.

The copy fixture observed 256 copied payload bytes in one stream write for a 256 B payload and zero copied payload bytes in two writes for a 128 KiB payload. Two coalesced frames borrowed all 768 B from the pipe. The fragmented fixture reported 4,096 copied payload bytes after two flushes. These are transport-owned copies identified at the stream and pipe boundaries. The pinned Go framer passes the header and original payload to the writer separately and fills its reusable receive slice with `io.ReadFull`.

The standard managed fixture completed 20 measured drains across five processes. Each batch loaded 33 additional sockets and 12 VFS handles. Each drain reached zero additional sockets, zero VFS handles, and zero of 29 reachable fixture objects. Post-drain managed heap deltas were −525,560 to −99,128 B, within the 1 MiB budget. Five opt-in probe runs covered 20 more drains, ten in each teardown order. All 560 sampled read tasks and 320 change notification records became unreachable at the expected stage. The first teardown step left zero VFS handles and either one listener socket after client disconnect or 16 client sockets after server dispose. The managed server and transport suites and the four pinned Go lifecycle and notification tests passed.

The paired lifecycle runner completed four 16-session batches per server, alternating client-first and server-first teardown. Four sessions were idle, four resumed fragmented 96 KiB writes, and eight delivered and replaced directory notifications. Both servers loaded 17 additional sockets and 12 share descriptors per batch. Client-first teardown reached one additional listener socket and zero share descriptors. Server-first teardown produced EOF on all 16 clients. Every stopped server returned to zero additional sockets and share descriptors. Go's stopped heap delta ranged from −26,664 to +21,112 B and C#'s from +137,448 to +351,224 B relative to their warm baselines.

## Host and transfer workloads

The Linux 6.8.0-138-generic x86-64 host was an AMD Ryzen 9 7950X. Benchmark processes used CPUs 8–15, eight distinct physical cores on one L3 cache. The local runner windows ran serially. The CPUs and their SMT siblings, 24–31, were available to unrelated jobs. Monitoring ran on CPU 2. The cgroup allowed CPUs 0–31, with unlimited CPU quota and zero observed throttling. Transfers used loopback and disposable ext4 shares.

One-second `mpstat` samples include builds, benchmark work, and I/O wait. The signed run overlapped compiler and VM work, with `pidstat` peaks of 780.6% for `VBCSCompiler` and 191.5% for `qemu-system-x86`, expressed as percentages of one logical CPU.

| Window | Host non-idle %, median (range) | CPUs 8–15 non-idle % | SMT siblings non-idle % |
| --- | ---: | ---: | ---: |
| Signed runner | 32.7 (8.1–90.7) | 45.1 (15.6–98.3) | 22.6 (1.6–91.9) |
| Framing and teardown | 12.9 (3.4–87.9) | 13.4 (1.9–87.2) | 10.5 (0.5–89.4) |
| Isolated transfers | 15.1 (1.0–79.2) | 28.2 (0.2–77.7) | 4.7 (0.0–78.5) |
| Encrypted runner | 9.6 (3.9–51.5) | 25.1 (12.8–98.9) | 1.3 (0.0–28.8) |
| Paired lifecycle | 7.4 (1.8–33.3) | 4.7 (1.0–98.7) | 1.0 (0.0–14.3) |
| Components | 5.1 (3.8–45.2) | 13.5 (12.5–42.5) | 0.8 (0.0–48.7) |
| Focused managed A/B | 9.8 (1.2–74.9) | 19.9 (0.6–66.7) | 1.8 (0.0–87.4) |
| Batching-only A/B | 9.4 (1.3–82.1) | 19.5 (1.1–81.0) | 2.6 (0.7–83.2) |

The four concurrent NTLMv2 sessions had one in-flight operation each. Separate reads and writes measured 16,384 operations (64 MiB) per trial at 4 KiB and 512 operations (512 MiB) at 1 MiB. Mixed trials alternated writes and readback at the same offset and measured 32,768, 4,096, and 280 operations at 4 KiB, 64 KiB, and 1 MiB. Separate reads used seeded files. The driver verified each read and verified written contents outside the measured write interval.

The signing-required runner used all six orders of Go, control, and current. The pinned Go client received a TCP reset during the final Go 1 MiB signed read, so the first window has five matched Go pairs for those reads and writes and six for all other signed cases. Both managed variants completed all six. The encryption runner alternated order across five Go/current pairs. The isolated window ran three triplets for each case, starting a fresh server and share for each variant. Each case started after a two-second sample with host non-idle at or below 15%, the assigned CPUs at or below 12%, and their SMT siblings at or below 10%. Background activity could rise during a case. The isolated window completed all workloads and retained all timings.

The signed runner and isolated window passed 126 SMB 3.0.2 signed wire probes. The encryption runner and isolated window passed 74 SMB 3.0.2 AES-128-CCM wire probes. Probes checked signed READ and WRITE requests and replies or authenticated transforms in both directions, with exact readback. The two SMB 3.1.1 encryption probes completed session setup with flags `0x0004` and received EOF on the first encrypted TREE_CONNECT. The timed encryption workload used SMB 3.0.2.

The table gives median matched ratios of current C# to the named reference, in order of throughput and p99. The 1 MiB mixed p99 is the third-slowest of 280 measured operations. The per-trial record includes throughput and p50, p95, and p99 latencies.

| Mode | Workload | Runner vs Go | Runner vs control | Isolated vs Go | Isolated vs control |
| --- | --- | ---: | ---: | ---: | ---: |
| Signed | 4 KiB read | 0.78× / 1.52× | 1.01× / 1.02× | 0.79× / 1.45× | 1.04× / 0.88× |
| Signed | 4 KiB write | 0.89× / 1.26× | 0.99× / 1.07× | 0.83× / 1.28× | 0.96× / 1.08× |
| Signed | 4 KiB mixed | 0.80× / 1.52× | 1.03× / 0.95× | 0.83× / 1.37× | 1.13× / 0.85× |
| Signed | 64 KiB mixed | 1.06× / 1.10× | 0.97× / 1.01× | — | — |
| Signed | 1 MiB read | 1.34× / 0.91× | 1.30× / 0.90× | 1.06× / 0.77× | 1.05× / 0.88× |
| Signed | 1 MiB write | 1.06× / 0.99× | 0.92× / 1.15× | 1.10× / 0.94× | 0.98× / 1.06× |
| Signed | 1 MiB mixed | 1.14× / 1.01× | 0.96× / 1.11× | 1.17× / 0.85× | 1.05× / 0.97× |
| Encrypted | 4 KiB read | 0.85× / 1.22× | — | 0.74× / 1.72× | 1.01× / 1.12× |
| Encrypted | 4 KiB write | 0.92× / 1.22× | — | 0.77× / 1.38× | 1.02× / 0.93× |
| Encrypted | 4 KiB mixed | — | — | 0.85× / 1.23× | 1.06× / 0.95× |
| Encrypted | 1 MiB read | 1.53× / 0.64× | — | 1.29× / 0.82× | 0.77× / 1.33× |
| Encrypted | 1 MiB write | 1.46× / 0.65× | — | 1.39× / 0.75× | 1.03× / 0.90× |
| Encrypted | 1 MiB mixed | — | — | 1.55× / 0.76× | 1.03× / 0.99× |

In the isolated window, Go retained the 4 KiB throughput and p99 lead in every workload by median paired ratio. C# led at 1 MiB with 1.06–1.55× Go throughput and p99 ratios of 0.75–0.94×. The largest variation against the managed control was in encrypted 1 MiB reads. The isolated case recorded throughput ratios from 0.58× to 1.71× and p99 ratios from 0.24× to 3.35×. SMT-sibling non-idle reached 78.5% during a current-server invocation in that case.

The focused managed A/B repeated encrypted 1 MiB reads and signed 4 KiB and 1 MiB writes. It sampled host and SMT-sibling activity across each measured driver invocation, including client setup and validation. A pair qualified for the low-contention comparison when both invocations averaged at most 30% host non-idle and 15% SMT-sibling non-idle. The raw results include every attempted pair.

| Focused workload | Low-contention pairs / attempted | Throughput ratio, median (range) | p99 ratio, median (range) |
| --- | ---: | ---: | ---: |
| Encrypted 1 MiB read | 4 / 8 | 0.961× (0.935–1.035×) | 1.119× (1.021–1.198×) |
| Signed 1 MiB write | 4 / 4 | 1.013× (0.981–1.035×) | 1.044× (0.613–1.113×) |
| Signed 4 KiB write | 4 / 4 | 0.967× (0.948–1.020×) | 1.041× (0.937–1.127×) |

Across all eight encrypted read pairs, the median ratios were 1.007× for throughput and 1.037× for p99. In the four low-contention pairs, current C# p99 was higher in every pair.

A second encrypted 1 MiB read comparison used a Release control built from `151cda4` with only `DirectTcpConnection.cs` restored to its pre-batching version. Six of eight pairs met the same contention criteria. Among those six, the current-to-control median ratios were 0.973× (0.847–1.083×) for throughput and 1.045× (0.657–1.209×) for p99. Current p99 was higher in four of six pairs. Across all eight attempts the median ratios were 0.973× and 1.045×. The remaining tail-latency difference is inconclusive given the spread and the direction changes across pairs. The published allocation, copy, and teardown checks passed.

## Reproduce

Set `cpus` to a list or range of logical CPUs available on the benchmark host.

```sh
current=151cda444abda6c1d6c9f057146ff34ee5586d97
control=e669d2a70188772559560d8d09066b06bf669788
SMB_SIGNING_GROUPS='small controls' taskset -c "$cpus" tests/performance/run-read-write.sh \
    --signing-required "$go_server" "$go_client" "$control" "$current"
taskset -c "$cpus" tests/performance/run-read-write.sh --encrypted "$go_server" "$go_client" "$current"
taskset -c "$cpus" tests/performance/run-lifecycle.sh "$go_server" "$current"
taskset -c "$cpus" tests/performance/run-components.sh "$go_server" "$current"
```

For framing and reachability, run the standard and `-p:SmbLifecycleProbes=true` Release builds of `Smb.Server.Tests.dll --measure-lifecycle` in five fresh processes each. Alternate the standard managed run with the Go framing benchmark. Run `Smb.Transport.Tests.dll --measure-copies` from the standard Release build. [Fixture commands and budgets](README.md#framing-and-connection-lifecycle)

For the isolated window, build the same driver and three servers as the runners. Start a fresh server and share for each case and variant, run a wire probe, then a warmup and the measured client. Use `-clients 4` and `-sign` or `-encrypt` as appropriate. Use 512 warmup iterations and 4,096 measured iterations per client at 4 KiB. Use 16 and 128 per client for separate 1 MiB reads or writes, and 8 and 35 pairs per client for mixed 1 MiB transfers. The three variant orders were current/control/Go, Go/current/control, and control/Go/current.

For the focused comparisons, alternate managed server order across qualifying pairs and sample `/proc/stat` immediately before and after each measured driver invocation. Before timing, wait up to 15 seconds for a one-second sample at or below 15% host non-idle and 10% sibling non-idle. For the batching-only control, extract the current snapshot and replace `src/Smb.Transport/DirectTcpConnection.cs` with the file from the control revision before building `Smb.Host` in Release.
