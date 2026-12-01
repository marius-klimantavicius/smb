# Signed 4 KiB mixed transfers at `0378247`

The managed baseline is integrated main at `03782474155d994dbfb16d318bbb7f8192544e65`. It contains the CMAC implementation from `4ba87d8` through `3867977`. The reference is Go server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` built with Go 1.26.0. The same driver uses go-smb2 `82da9adcf15307deb147fbe4a0732d0e0b657e2c` built with Go 1.22.2. [Prior signing results](signing-4ba87d8.md)

## Managed profile before the change

Separate EventPipe traces captured the Release baseline during sustained signed transfers. The CPU trace had 10,096 samples labeled `Managed` and 28,775 labeled `External` over 3.14 seconds. Of the managed-labeled samples, 942 contained `SocketPal.TryCompleteSendTo`, 692 contained `SocketPal.TryCompleteReceive`, 51 contained a resolved `SmbSigner` method, and 44 contained `RandomAccess`. These are inclusive counts of resolved stack frames and can overlap. Inlining can hide method names. Linux perf permissions limited attribution to the runtime's sampled stacks.

The 3.13-second allocation trace recorded 1,770 allocation ticks representing 188.7 MB of sampled allocation weight. Cancellation callback nodes, registration objects, and linked token sources accounted for 113.0 MB (60%). The largest allocation sites for those types were below the framing read and write methods. Read state-machine boxes accounted for 20.0 MB, leased frames for 19.2 MB, and `Smb.Wire.Header` for 19.7 MB. The weighted event sums estimate bytes allocated during the trace.

The baseline uses two writes for a 4,176-byte READ reply because the SMB message exceeds the transport's 4 KiB stream threshold. The candidate buffers up to 8 KiB including the Direct-TCP header on a server socket. It uses the contiguous write path and awaits the flush while holding the write gate. Larger replies use direct stream writes. The server signs replies before framing, and the local filesystem backend uses bounded positional I/O.

In a separate syscall trace, the baseline made 4,096 successful 4-byte sends and 4,096 successful 4,176-byte sends for the READ replies. The candidate made 4,096 successful 4,180-byte sends. The timed trials ran without strace.

## Paired measurements

Each cell gives the median and full range across six trials for the default signing policy. CPU is server process user plus system time for the measured driver invocation, including client setup and teardown. Throughput and latencies use the timed transfer interval.

| Window | Metric | Pinned Go | Integrated baseline | Candidate |
| --- | --- | ---: | ---: | ---: |
| First | MiB/s | 324.28 (166.75–326.80) | 256.32 (203.04–269.86) | 272.46 (260.51–281.27) |
| First | p50 (µs) | 44.95 (44.71–79.33) | 55.01 (52.95–67.76) | 52.03 (50.97–54.12) |
| First | p95 (µs) | 67.08 (65.36–182.10) | 93.91 (89.16–132.12) | 89.11 (85.12–92.91) |
| First | p99 (µs) | 89.72 (87.13–303.48) | 128.71 (120.89–188.07) | 119.65 (112.53–124.11) |
| First | Server CPU (ms) | 910 (890–990) | 2,195 (2,010–2,310) | 2,120 (2,030–2,300) |
| Repeat | MiB/s | 322.87 (321.83–328.85) | 256.55 (252.99–273.06) | 269.43 (265.00–281.39) |
| Repeat | p50 (µs) | 45.01 (44.56–45.18) | 54.96 (52.56–55.64) | 52.69 (50.60–53.69) |
| Repeat | p95 (µs) | 67.54 (64.79–68.00) | 95.20 (87.96–97.42) | 89.31 (84.58–91.28) |
| Repeat | p99 (µs) | 90.17 (86.55–92.92) | 129.63 (119.88–133.27) | 118.76 (112.72–121.29) |
| Repeat | Server CPU (ms) | 900 (890–910) | 2,320 (2,070–2,360) | 2,160 (2,040–2,310) |

In the first and repeat windows, median candidate-to-baseline paired ratios were 1.048× and 1.050× for throughput, 0.950× and 0.964× for p50, and 0.914× and 0.908× for p99. Throughput and p50 improved in 11 of 12 pairs, and p99 improved in 10 of 12. The slower Go and baseline trials remained in the first window. In the repeat window, the candidate reached 83% of Go throughput with 17% higher p50, 32% higher p99, and 2.39× the server CPU by median paired ratio.

The signing-required comparison used two more windows of six pairs. Median candidate-to-baseline paired ratios were 1.049× and 1.039× for throughput, 0.971× and 0.968× for p50, and 0.916× and 0.939× for p99. Each of those metrics improved in 11 of 12 pairs. [Per-trial timings and wire checks](Results/signed-transfers-0378247.txt)

### Default signing policy controls

The ratios are candidate divided by integrated baseline for six paired trials. Each cell shows the median and full range.

| Workload | Throughput ratio | p99 ratio |
| --- | ---: | ---: |
| 4 KiB read | 1.019 (1.002–1.092) | 0.928 (0.881–0.949) |
| 4 KiB write | 0.998 (0.974–1.018) | 0.964 (0.933–1.027) |
| 64 KiB mixed | 0.985 (0.964–1.014) | 1.030 (1.007–1.078) |
| 1 MiB mixed | 0.990 (0.951–1.017) | 1.141 (0.794–1.563) |
| 1 MiB read | 0.993 (0.941–1.016) | 1.022 (0.894–1.137) |
| 1 MiB write | 1.003 (0.973–1.012) | 0.981 (0.843–1.121) |

The standalone 4 KiB read p99 improved in all six pairs. The standalone write already uses one send for its 84-byte framed reply. At 64 KiB, p99 rose 3% by median paired ratio. The 1 MiB mixed p99 had the widest spread. The largest mixed controls retained 1.07× and 1.21× Go throughput at 64 KiB and 1 MiB, respectively, by median paired ratio.

In a separate signing-required 1 MiB mixed comparison, each trial started a fresh server for that workload. The candidate-to-baseline ratios were 1.020× (0.990–1.064) for throughput and 0.933× (0.660–1.100) for p99. The comparison used all six server orders.

## Validation

All 216 probes verified an authenticated, unencrypted SMB 3.0.2 session, one signed request and reply for each of READ and WRITE, and exact readback. The Release solution built with zero warnings and errors. The transport, server, client, cryptography, host, and local filesystem test executables passed. The buffer-copy fixture observed one stream write for the 256-byte frame and two writes with zero payload copies for the 128 KiB frame.

## Reproduction

Use Release builds with the default runtime tiering and disposable ext4 shares. The measurements used .NET SDK 10.0.114, .NET runtime 10.0.14, Linux 6.8.0-138-generic x86-64, and CPUs 8–15 on a Ryzen 9 7950X. The eight CPUs are distinct physical cores on one L3 cache. Their SMT siblings remained available to other jobs. One-second `mpstat` samples across CPUs 8–15 showed median non-idle activity of 32.3% (12.8–87.2%) in the default signing run and 59.3% (19.6–69.1%) in the signing-required 4 KiB run, including builds.

The runner builds clean Git snapshots and creates a fresh server and share for each variant. It exercises four NTLMv2 sessions over SMB 3.0.2 with one in-flight operation per session. Each timed 4 KiB mixed case measures 32,768 operations and follows a 4,096-operation warmup with a separate client. The runner uses all six server orders and reverses their sequence in the second 4 KiB window. Run the commands from the commit containing this report.

Set `cpus` to a list or range of logical CPUs available on the benchmark host.

```sh
baseline=03782474155d994dbfb16d318bbb7f8192544e65
candidate=$(git rev-parse HEAD)
taskset -c "$cpus" tests/performance/run-read-write.sh --signed \
    /path/to/go-smb-server /path/to/go-smb2 "$baseline" "$candidate"
SMB_SIGNING_GROUPS='small repeat' taskset -c "$cpus" tests/performance/run-read-write.sh --signing-required \
    /path/to/go-smb-server /path/to/go-smb2 "$baseline" "$candidate"
SMB_SIGNING_GROUPS=large-mixed taskset -c "$cpus" tests/performance/run-read-write.sh --signing-required \
    /path/to/go-smb-server /path/to/go-smb2 "$baseline" "$candidate"
```

For the profiles, start a fresh baseline server per trace with `ntlm-auth --dialect 0302 --addr 127.0.0.1:0 --dir "$share"`, and warm it using the same pinned driver at `-sign -clients 4 -operation mixed -size 4096 -count 4096`. Start the longer run at `-count 65536` about 0.5 seconds before attaching `dotnet-trace collect -p "$pid" --profile cpu-sampling --duration 00:00:03`. Repeat with `--profile gc-verbose` on a fresh server. Pin the host and driver to CPUs 8–15. Count CPU records from `Microsoft-DotNETCore-SampleProfiler` by label and stack contents, and sum `GCAllocationTickTraceData.AllocationAmount64` by `TypeName` for allocation weights. The recorded traces used dotnet-trace 6.0.257301 and TraceEvent 3.2.6 to resolve the stacks.

For the syscall check, start each managed host with the same loopback setup under `strace -f -s 0 -e trace=sendto -o "$log"`. Run the pinned driver at `-clients 4 -operation mixed -size 4096 -count 1024` using the default signing policy. Count successful `sendto` calls by their requested length, matching unfinished and resumed calls by thread ID.
