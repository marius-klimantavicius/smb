# Encrypted SMB file transfers with a writable receive lease

Switching from pooled scratch (`898b880`) to the writable receive lease (`770423c`) increased **encrypted 1 MiB write throughput by a median 2.6% across 12 matched trials** on loopback. The window medians were +3.1% and +1.9%, with higher throughput in four of six pairs in each. Individual changes ranged from −7.6% to +18.6%. Write p99 was lower in six of twelve pairs. The 4 KiB transfer differences were small relative to their spread. The 1 MiB read slowdown in the first window (−4.8%) did not recur in the second (+0.04%). [Per-trial timings, wire probes, host samples and transport checks](Results/encrypted-frame-lease-770423c.txt)

## Transfer results

The first table gives the median of the twelve trial values for each server. Each trial's p99 uses 16,384 operations at 4 KiB or 512 at 1 MiB.

| Transfer | Go MiB/s | Baseline MiB/s | Lease MiB/s | Go p99 µs | Baseline p99 µs | Lease p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 KiB read | 255.1 | 218.3 | 218.7 | 127.3 | 153.3 | 154.1 |
| 4 KiB write | 250.9 | 223.9 | 223.4 | 125.2 | 154.0 | 155.0 |
| 1 MiB read | 613.2 | 944.8 | 934.1 | 10,988.3 | 7,110.7 | 7,070.9 |
| 1 MiB write | 640.0 | 928.2 | 956.2 | 9,076.6 | 6,113.1 | 6,018.3 |

The second table compares the two managed revisions within each trial. Percentages are medians of `100 × (lease / baseline − 1)`. Positive throughput and negative p99 favor the lease. All twelve pairs are included.

| Transfer | Throughput W1 | Throughput W2 | Throughput, 12 pairs (range) | Higher throughput | p99 W1 | p99 W2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 KiB read | -0.2% | +1.1% | +0.9% (-7.8 to +10.8%) | 7/12 | +0.6% | +2.0% |
| 4 KiB write | +0.2% | -0.2% | -0.2% (-14.7 to +7.6%) | 6/12 | -1.4% | -1.9% |
| 1 MiB read | -4.8% | +0.04% | -1.9% (-16.2 to +6.0%) | 5/12 | +1.6% | -2.8% |
| 1 MiB write | +3.1% | +1.9% | +2.6% (-7.6 to +18.6%) | 8/12 | +1.2% | -0.04% |

The 1 MiB write case also used fewer server CPU ticks in ten of twelve pairs (median paired change −2.9%). That counter includes the verifying reads after each write phase, so it gives a whole-invocation CPU comparison.

## Host contention

Both windows ran back-to-back on Linux 6.8.0-138-generic, AMD Ryzen 9 7950X, .NET SDK 10.0.114 and runtime 10.0.14. Client and server shared CPUs 8–15, eight physical cores on one L3. Other workloads could run on these CPUs and on their SMT siblings, 24–31. Each enclosing cgroup with a CPU quota setting allowed unlimited CPU time. The machine used the powersave governor with the balance_performance preference on CPU 8.

The table gives median non-idle percentage with the observed range from one-second `mpstat` intervals, including the benchmark processes. Two-second `pidstat` samples also caught QEMU at 230% of one CPU and VBCSCompiler at 174% during the first window. The second window recorded peaks of 223% and 270% for those processes. Both monitors ran on CPU 2.

| Window (UTC, 26 Nov 2026) | One-minute load, start → end | Whole host | CPUs 8–15 | SMT siblings 24–31 |
| --- | ---: | ---: | ---: | ---: |
| 07:39:56–07:42:55 | 0.79 → 4.47 | 9.8% (3.7–37.0) | 26.3% (12.2–74.2) | 1.0% (0.0–17.9) |
| 07:42:55–07:45:53 | 4.47 → 5.33 | 9.6% (3.6–36.4) | 26.2% (12.4–63.3) | 0.6% (0.0–28.2) |

## Workload

The baseline, `898b880d92238e1287f5c79912388e7ecbb5a436`, exposes the writable lease but copies each incoming encrypted frame into a second pooled array before decryption. The candidate, `770423cc2339f2548d402845f625a0ad2d7440f7`, opens the transform in the lease and clears the used slice after handling it. With either a contiguous socket-reader array or an already assembled partial frame, this removes one server scratch rental, one full-frame copy and the subsequent clear-and-return of that scratch array. A complete multi-segment frame can still require coalescing, and large partial frames can copy previously received bytes when their assembly buffer grows.

The pinned go-smb2 client (`82da9adcf15307deb147fbe4a0732d0e0b657e2c`, Go 1.22.2) drove both Release builds and the pinned Go encrypted server (`d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, Go 1.26.0). Each window had six trials, one per permutation of the three servers. The second window reversed the sequence of permutations. Each server started in a fresh process with an empty ext4 share on loopback, then ran the same probe and workload order. Builds finished before the first window. [Transfer runner](run-read-write.sh)

Four NTLMv2 sessions each issued one synchronous file operation at a time. Each 4 KiB case warmed up with 512 operations per session and measured 4,096 per session (64 MiB total). Each 1 MiB case warmed up with 16 and measured 128 per session (512 MiB total). The client compared every byte of each read and read back every range of each write using offset-marked deterministic data. Payload throughput includes worker loop overhead and read comparisons. Call latency measures the individual `ReadAt` or `WriteAt`. Both exclude file seeding, write readback and teardown. The raw server CPU ticks cover the whole measured client invocation, including those untimed steps. [Client timing and verification](GoReadWrite/main.go)

## Transform verification

All 72 probes passed. Before timing each server, the client captured a WRITE and a READ at both sizes. Each call produced one request transform and one reply transform with the expected `fd534d42` identifier, session ID, encrypted flag and original length. The client negotiated SMB 3.0.2 with required encryption, used AES-128-CCM and matched the plaintext readback. The table gives the verified original SMB message lengths in bytes. [Wire checks](GoReadWrite/encrypted.go)

Each outer transform adds 52 bytes, excluding the four-byte Direct-TCP prefix. These lengths explain why the receive change can remove a much larger copy on a 1 MiB WRITE than on a 1 MiB READ.

| File payload | WRITE request / reply | READ request / reply | Incoming bytes copied to baseline scratch per WRITE / READ |
| --- | ---: | ---: | ---: |
| 4 KiB | 4,208 / 80 | 113 / 4,176 | 4,260 / 165 |
| 1 MiB | 1,048,688 / 80 | 113 / 1,048,656 | 1,048,740 / 165 |

## Transport copies and allocations

All 17 transport tests passed at each revision. On both, the writable view reused the contiguous stream-reader storage and the already assembled partial-frame buffer. Caller-supplied pipe storage stayed isolated, and repeated writable access reused the same view. In the separate copy probe, two coalesced read-only frames borrowed all 768 payload bytes (zero copied), and a 4,096-byte frame split over two flushes copied all 4,096 bytes into its assembly buffer. The production change removes the subsequent server scratch copy on the reused-storage paths. [Writable lease tests](../Smb.Transport.Tests/TransportTests.cs) · [Buffer-identity probe](../Smb.Transport.Tests/CopyMeasurements.cs)

The existing framing allocation fixture counts process-wide managed bytes for sender and receiver after a 256-frame warmup. The 128 KiB case crosses the 64 KiB pipe pause threshold. These measurements cover the transport round trip. They cannot quantify per-request decryption allocations or how often a pool rental allocated a new array. The table shows the median (minimum–maximum) in allocated bytes per frame from four fresh processes per revision. [Framing fixture](../Smb.Server.Tests/LifecycleMeasurements.cs) · [Existing budgets](README.md#buffer-copies-and-budgets)

| Payload | Caller cancellation | Baseline B/frame | Lease B/frame | Budget B/frame |
| --- | --- | ---: | ---: | ---: |
| 256 B and 4 KiB | Default | 64.0 (all) | 64.0 (all) | 96 |
| 256 B and 4 KiB | Supplied | 224.0 (all) | 224.0 (all) | 256 |
| 128 KiB | Default | 597.0 (528.9–832.6) | 529.9 (496.1–594.4) | 768 |
| 128 KiB | Supplied | 944.1 (944.1–946.1) | 944.1 (944.1–979.7) | 1,152 |

The baseline exceeded the 128 KiB default-token budget once (832.6 B/frame). All candidate samples stayed within budget. Both revisions have identical transport code, and this fixture exercises framing without decrypting a request.

## Reproduce

Set `go_server` and `go_client` to checkouts containing the pinned commits. Supplying both managed revisions selects the two-window SMB 3.0.2 comparison.

Set `cpus` to a list or range of logical CPUs available on the benchmark host.

```sh
taskset -c "$cpus" tests/performance/run-read-write.sh --encrypted \
    "$go_server" "$go_client" 898b880 770423c
```

For the transport checks, build both test projects in each clean Git snapshot with `dotnet build -c Release -p:RestoreLockedMode=true`. Run the following from each snapshot on the same CPUs. Run the final command in four fresh processes per revision, alternating which revision goes first in each pair. Its first six rows measure framing allocations.

```sh
transport=tests/Smb.Transport.Tests/bin/Release/net10.0/Smb.Transport.Tests.dll
server=tests/Smb.Server.Tests/bin/Release/net10.0/Smb.Server.Tests.dll
taskset -c "$cpus" dotnet "$transport"
taskset -c "$cpus" dotnet "$transport" --measure-copies
taskset -c "$cpus" dotnet "$server" --measure-lifecycle
```
