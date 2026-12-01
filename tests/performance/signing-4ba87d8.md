# Short-message SMB signing at `4ba87d8`

The starting managed revision was `2c4f08b99ae718d110672409c73661ef08bb9dbb`, with the same signing implementation as the [Phase 5 measurements](phase5-7e6e63c.md). The candidate was `4ba87d800239399973e991a1adf41b69e9cba056`. Both used Release builds with .NET SDK 10.0.114 and runtime 10.0.14. The Go server was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0. The same `go-smb2` client at `82da9adcf15307deb147fbe4a0732d0e0b657e2c` and Go 1.22.2 drove every transfer. [Per-trial output](Results/signing-4ba87d8.txt)

## Where signing spends time

For each 4 KiB read or write, the server verifies the request and signs the reply. The pinned client sends 113-byte READ requests and 4,208-byte WRITE requests. The managed server sends 4,176-byte READ replies and 80-byte WRITE replies. In the baseline, each block of an 80- or 113-byte message goes through a separate ECB transform call. The larger messages rent an array, copy the message, apply the CMAC subkey and padding, run the native CBC transform in place, clear and return the scratch, and finalize the CBC transform to reset its IV. The server also rents a separate copy for verification because the public verifier writes the computed tag back into the message.

In a separate baseline EventPipe trace of 262,144 mixed 4 KiB requests, signing and CMAC accounted for 1,194 of 21,996 ms of sampled stack weight labeled `CPU_TIME`. Within that weight, 925 ms included the pooled CBC path and 240 ms included the incremental ECB path. The provider stacks included OpenSSL cipher updates and finalization. The largest leaf across the process was the thread pool semaphore wait at 9,150 stack-ms. The runtime sampling weights describe stack observations. Native and kernel CPU attribution was unavailable under the host's perf permissions.

The candidate uses x86 AES instructions through 4,352 bytes with an expanded AES-128 key per signer. It chains blocks in registers and consumes the message before writing the final tag. This avoids the per-block provider calls and, for 128–4,352 bytes, the CBC scratch buffer and reset. The existing subkeys, final-block padding rules and signer lock apply. The expanded round keys are zeroed when the signer is disposed. Larger messages and CPUs without the required instructions use the existing transforms.

### CMAC components

Times are µs per operation, shown as median and full range across six trials. The candidate cut 256-byte sign and verify times by 77% and 72%, respectively. The actual 4 KiB data-packet sizes took about 20% less time. Summing the relevant component medians gives 3.68 → 2.23 µs of signing and verification time for a read and 3.32 → 2.21 µs for a write. Each candidate operation through 4,208 bytes allocated zero bytes, compared with 24 B/op for the baseline at 256 bytes and up. Both managed builds allocated 24 B/op at the larger sizes. Go allocated 64 B/op throughout.

| Message bytes | Operation | Go | Managed baseline | Candidate |
| ---: | --- | ---: | ---: | ---: |
| 80 | Sign | 0.121 (0.120–0.155) | 0.643 (0.583–0.710) | 0.065 (0.064–0.085) |
| 80 | Verify | 0.128 (0.126–0.153) | 0.690 (0.623–0.756) | 0.126 (0.124–0.127) |
| 113 | Sign | 0.170 (0.169–0.198) | 0.989 (0.923–1.191) | 0.101 (0.099–0.107) |
| 113 | Verify | 0.178 (0.176–0.185) | 1.068 (0.967–2.017) | 0.141 (0.138–0.145) |
| 256 | Sign | 0.290 (0.288–0.294) | 0.692 (0.638–0.790) | 0.157 (0.156–0.163) |
| 256 | Verify | 0.298 (0.294–0.314) | 0.693 (0.676–0.786) | 0.195 (0.193–0.202) |
| 4,176 | Sign | 4.130 (4.061–4.237) | 2.614 (2.575–2.741) | 2.085 (2.074–2.115) |
| 4,176 | Verify | 4.101 (4.064–4.174) | 2.661 (2.611–2.777) | 2.127 (2.105–2.439) |
| 4,208 | Sign | 4.111 (4.080–4.448) | 2.631 (2.578–2.716) | 2.097 (2.089–2.139) |
| 4,208 | Verify | 4.130 (4.108–4.454) | 2.677 (2.642–2.758) | 2.141 (2.120–2.208) |
| 65,648 | Sign | 63.416 (63.182–65.853) | 33.918 (33.378–46.069) | 33.728 (33.514–34.394) |
| 65,648 | Verify | 63.380 (63.188–67.199) | 33.662 (33.447–34.963) | 33.919 (33.547–35.208) |
| 1,048,688 | Sign | 1,017.436 (1,011.094–1,050.737) | 528.803 (525.306–550.187) | 529.813 (523.998–546.577) |
| 1,048,688 | Verify | 1,012.258 (1,009.847–1,030.709) | 528.032 (525.147–543.257) | 531.630 (526.082–564.786) |

## Signing-required 4 KiB mixed I/O

Each cell gives the median and full range across six trials. CPU time is per server process over the driver invocation.

| Window | Metric | Go | Managed baseline | Candidate |
| --- | --- | ---: | ---: | ---: |
| First | Throughput (MiB/s) | 307.25 (151.30–323.08) | 237.88 (194.79–246.18) | 252.43 (231.61–262.39) |
| First | p50 (µs) | 47.10 (45.20–87.03) | 60.20 (58.22–69.85) | 55.81 (53.87–59.58) |
| First | p99 (µs) | 96.07 (88.24–329.98) | 132.53 (126.16–200.21) | 130.35 (124.31–158.47) |
| First | Server CPU (ms) | 940 (910–1,100) | 2,410 (2,290–2,610) | 2,285 (2,170–2,380) |
| Repeat | Throughput (MiB/s) | 306.53 (260.68–315.03) | 232.13 (195.14–237.27) | 247.76 (231.55–257.49) |
| Repeat | p50 (µs) | 47.20 (46.14–55.60) | 61.53 (59.81–70.00) | 57.04 (55.33–60.69) |
| Repeat | p99 (µs) | 96.69 (90.16–116.33) | 137.48 (134.46–193.47) | 134.57 (124.38–153.15) |
| Repeat | Server CPU (ms) | 940 (920–1,080) | 2,495 (2,420–2,710) | 2,350 (2,230–2,430) |

Compared with the managed baseline, median matched throughput improved 7% in both windows and improved in 11 of 12 pairs. Median matched p50 and server CPU time fell 7% in both windows. Matched p99 ratios were 1.01× and 0.96×, with about 4% lower matched p95 in both windows. Go retained higher typical 4 KiB throughput and lower typical latency. The candidate reached 82% of Go throughput by median matched ratio in both windows.

## Transfer controls

Each control row reports the median and full range over six trials. The candidate/baseline columns give the medians and ranges of matched ratios.

| Workload | Go MiB/s | Baseline MiB/s | Candidate MiB/s | Throughput ratio | p99 ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4 KiB read | 328.53 (312.38–334.45) | 234.75 (215.87–243.63) | 247.63 (195.49–255.23) | 1.06 (0.80–1.18) | 0.93 (0.90–1.40) |
| 4 KiB write | 311.37 (299.45–318.69) | 248.84 (247.35–254.84) | 265.87 (229.92–272.19) | 1.07 (0.92–1.10) | 0.91 (0.90–1.18) |
| 64 KiB mixed | 1,000.04 (936.22–1,014.65) | 1,058.83 (970.11–1,113.10) | 1,057.13 (977.99–1,104.55) | 0.99 (0.96–1.09) | 1.00 (0.73–1.22) |
| 1 MiB mixed | 1,060.11 (1,007.10–1,102.10) | 1,324.07 (1,276.94–1,351.60) | 1,314.47 (1,211.26–1,344.86) | 0.99 (0.92–1.03) | 1.04 (0.78–1.17) |
| 1 MiB read | 1,002.85 (672.15–1,113.84) | 1,485.17 (898.00–1,505.81) | 1,421.05 (851.27–1,519.93) | 0.95 (0.67–1.69) | 0.95 (0.47–2.35) |
| 1 MiB write | 1,033.15 (905.57–1,040.16) | 1,169.55 (1,129.66–1,237.39) | 1,134.14 (732.37–1,212.46) | 0.94 (0.64–1.02) | 1.26 (0.94–3.88) |

The 64 KiB and 1 MiB mixed controls retained their throughput advantage over Go at median matched ratios of 1.07× and 1.21×. Separate 1 MiB write throughput and p99 varied enough to trigger an isolated follow-up. The slowest candidate write had 19.44 ms p99 with 1,800 ms server CPU, within the managed baseline CPU range of 1,750–1,900 ms.

The isolated 1 MiB cases used a fresh server for every variant and operation. In the first isolated write window, a baseline listener stopped accepting connections before a wire probe in trial 2. The complete write window was rerun from trial 1. The table uses six complete trials for each operation. Candidate throughput against Go was 1.14× for reads and 1.12× for writes by median matched ratio.

| Isolated workload | Go MiB/s | Baseline MiB/s | Candidate MiB/s | Throughput ratio | p99 ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB read | 1,075.40 (816.64–1,091.90) | 1,405.11 (948.15–1,452.79) | 1,210.27 (949.96–1,466.42) | 0.99 (0.69–1.45) | 1.00 (0.67–1.50) |
| 1 MiB write | 1,023.88 (854.94–1,065.25) | 1,153.43 (992.14–1,192.18) | 1,131.40 (1,087.28–1,184.42) | 1.01 (0.93–1.10) | 0.98 (0.79–1.23) |

The candidate was retained for the repeatable 4 KiB throughput, median latency and server CPU improvements. The mixed large-payload controls and the isolated 1 MiB follow-up were close to baseline by median matched ratios.

## Correctness

The Release solution built with zero warnings and errors. The SMB cryptography, server and client checks passed. Cryptography checks also passed with `DOTNET_EnableHWIntrinsic=0`. The signature test compares concurrent calls against the incremental CMAC implementation across full and partial blocks, including packets at and around the fast-path cutoff. The complete benchmark windows passed 180 wire probes, verifying signed reads and writes in both directions with exact readback.

## Reproduction

Use this repository's focused Release runners with checkouts containing the pinned Go commits. The recorded host was an AMD Ryzen 9 7950X on Linux 6.8.0-138-generic x86-64 with OpenSSL 3.0.13. CPUs 8–15 are distinct physical cores on one L3 cache. Their SMT siblings remained available to other jobs. The disposable loopback shares were on ext4. One-second `mpstat` samples showed CPU 8–15 non-idle activity at a median 35.4% (13.5–91.1%) during the first transfer run including builds, and 14.6% (12.6–73.5%) during the component run including builds.

Set `cpus` to a list or range of logical CPUs available on the benchmark host.

```sh
baseline=2c4f08b99ae718d110672409c73661ef08bb9dbb
candidate=4ba87d800239399973e991a1adf41b69e9cba056
taskset -c "$cpus" tests/performance/run-read-write.sh --signing-required /path/to/go-smb-server /path/to/go-smb2 "$baseline" "$candidate"
taskset -c "$cpus" tests/performance/run-components.sh --signing /path/to/go-smb-server "$baseline" "$candidate"
SMB_SIGNING_GROUPS=large-read taskset -c "$cpus" tests/performance/run-read-write.sh --signing-required /path/to/go-smb-server /path/to/go-smb2 "$baseline" "$candidate"
SMB_SIGNING_GROUPS=large-write taskset -c "$cpus" tests/performance/run-read-write.sh --signing-required /path/to/go-smb-server /path/to/go-smb2 "$baseline" "$candidate"
```

The transfer runner builds both managed snapshots with server tiering at the runtime default. It uses four concurrent NTLMv2 sessions over SMB 3.0.2 with client-required signing. Each variant gets a fresh server and share. It runs 4 KiB and 1 MiB wire probes and starts a separate warmup client before each timed client. The six variant orderings are reversed in the 4 KiB repeat window. Mixed 4 KiB, 64 KiB and 1 MiB cases have 32,768, 4,096 and 280 measured requests, respectively. The two separate operations have 16,384 requests per 4 KiB case and 512 per 1 MiB case. Server CPU time is process user plus system time from `/proc/PID/stat` over the entire measured driver invocation, including client setup and teardown. Throughput and latency use the driver's timed transfer interval.

The signing component runner uses six fresh processes per implementation with all six variant orders, Go `-test.cpu=1`, a 300 ms target per measurement, and managed `DOTNET_TieredCompilation=0`. Each size is the SMB message length in bytes, including the header. The 256-byte case matches the Phase 5 component fixture.

For the stack sample, start each Release host with the same loopback settings and affinity. Warm it with the same client at `-sign -clients 4 -operation mixed -size 4096 -count 4096`. Attach `dotnet-trace collect -p PID --profile cpu-sampling --format Speedscope --duration 00:00:06` and start the same driver with `-count 32768` about 0.7 seconds after launching the trace. Sum the intervals marked `CPU_TIME` in the exported stacks by their containing signing methods. Thread stacks span overlapping time intervals.
