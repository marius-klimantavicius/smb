# Phase 5 performance validation

The managed source and test harnesses came from a clean Git snapshot of `ef4969f688b15e4536988b8f0c69a05c2d2de836`. The reference was Go server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0. The read/write driver used go-smb2 `82da9adcf15307deb147fbe4a0732d0e0b657e2c` with Go 1.22.2. Managed builds used Release, .NET SDK 10.0.114, and runtime 10.0.14. Loopback file transfers and paired lifecycle samples used disposable ext4 shares.

[Per-trial measurements and host settings](Results/phase5-ef4969f.txt)

## Host and concurrent load

The host ran Linux 6.8.0-138-generic x86-64 on an AMD Ryzen 9 7950X with 32 online logical CPUs. The runners and their children were pinned to CPUs 8–15, eight distinct physical cores on one L3 cache. SMT siblings 24–31 stayed available to the rest of the host. The cgroup v2 effective CPU set was 0–31. All applicable `cpu.max` values were `max 100000`, and the runner's cgroup recorded zero throttled periods. Its CPU weight was 100, with weight 10 at the enclosing T3 app slice and 100 at every other ancestor that exposed a weight. The effective memory ceiling was 129,862,758,400 bytes. CPUs 8–15 used `amd-pstate-epp` in active mode, the `powersave` governor, `balance_performance`, and 400–5,881 MHz policy limits. The component runner used `DOTNET_TieredCompilation=0` and Go `-test.cpu=1`. Other runs used the default runtime settings.

The machine was shared during these runs. The monitors stayed on CPU 2. One-second `mpstat -P ALL 1` samples include setup, builds, and benchmark activity. Two-second `pidstat -u 2` samples showed concurrent compiler, test, agent, VM, and desktop activity. Individual samples included `VBCSCompiler` at 538.5% of one logical CPU during the encrypted comparison and `qemu-system-x86` at 266.7% during the framing and teardown run. The load averages count runnable and uninterruptible work across the host. Aggregate telemetry cannot attribute an individual request's latency to scheduling, I/O, or server processing.

| Run | 1-minute load, start → end | Host non-idle %, median (range) | CPUs 8–15 non-idle %, median (range) | SMT siblings non-idle %, median (range) |
| --- | ---: | ---: | ---: | ---: |
| Encrypted | 7.42 → 6.41 | 15.1 (4.9–94.7) | 34.3 (12.1–96.5) | 6.1 (0.3–91.8) |
| Signed | 6.41 → 16.37 | 31.6 (4.1–94.5) | 45.6 (13.4–96.9) | 23.8 (1.0–94.4) |
| Paired lifecycle | 16.37 → 13.00 | 29.9 (6.6–58.5) | 27.9 (2.6–83.2) | 21.5 (1.8–56.8) |
| Components | 13.00 → 10.86 | 24.0 (9.2–70.9) | 26.7 (4.6–69.8) | 16.8 (1.3–78.5) |
| Framing and teardown | 10.86 → 11.38 | 25.0 (4.8–95.8) | 22.5 (3.8–97.4) | 15.2 (1.1–94.8) |
| Batching A/B and mixed transfers | 11.38 → 18.88 | 32.4 (5.0–89.0) | 50.1 (2.1–96.3) | 17.5 (0.6–88.0) |
| Batching A/B follow-up | 16.67 → 15.18 | 34.0 (16.4–55.7) | 53.3 (34.9–75.6) | 18.8 (2.0–64.5) |
| Write-only and mixed guard | 10.17 → 15.58 | 35.5 (11.4–90.3) | 66.8 (33.5–94.6) | 15.3 (1.1–91.2) |

## Separate reads and writes

Each cell gives the median and observed minimum–maximum across five trials. Four sessions contribute 16,384 operations per 4 KiB trial and 512 per 1 MiB trial. The signed run used the default signing policy and verified signed requests and replies. The encrypted run required SMB 3.0.2 AES-128-CCM and verified the request and response transforms and exact readback. All 20 per-mode wire probes passed. The SMB 3.1.1 probe again completed authentication on both servers, then received EOF at the first encrypted TREE_CONNECT.

| Mode | Payload | Operation | Go MiB/s | C# MiB/s | Go p99 µs | C# p99 µs |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Encrypted | 4 KiB | Read | 251 (197–256) | 196 (177–200) | 132 (128–199) | 179 (171–204) |
| Encrypted | 4 KiB | Write | 241 (197–250) | 216 (184–231) | 129 (127–177) | 157 (147–234) |
| Encrypted | 1 MiB | Read | 605 (438–638) | 962 (933–1,029) | 11,608 (10,650–23,570) | 7,073 (5,661–7,377) |
| Encrypted | 1 MiB | Write | 631 (258–650) | 900 (873–913) | 9,518 (9,454–42,966) | 6,772 (6,281–6,893) |
| Signed | 4 KiB | Read | 265 (253–298) | 206 (169–236) | 115 (106–121) | 191 (143–223) |
| Signed | 4 KiB | Write | 278 (264–315) | 238 (199–252) | 107 (93–118) | 146 (131–184) |
| Signed | 1 MiB | Read | 1,077 (776–1,099) | 1,406 (1,043–1,449) | 5,382 (5,010–12,042) | 4,327 (4,209–7,339) |
| Signed | 1 MiB | Write | 980 (756–1,046) | 1,112 (758–1,207) | 5,867 (5,352–15,377) | 5,333 (4,650–18,326) |

At 4 KiB, encrypted C# p99 was higher in four of five pairs for both operations. The median paired gaps were +51 µs for reads (−29 to +72 µs) and +29 µs for writes (−30 to +105 µs). Median paired throughput ratios at 1 MiB were 1.54× for encrypted reads, 1.44× for encrypted writes, 1.31× for signed reads, and 1.11× for signed writes. C# had lower p99 in every encrypted 1 MiB pair and four of five signed pairs for each operation. Go's fifth encrypted trial included a 42.97 ms write p99. The range includes that trial.

## Encrypted 4 KiB investigation

The managed 4 KiB seal and open component medians were 5.09 and 3.62 µs, compared with 9.86 and 8.98 µs for Go. Those isolated timings cover CCM and fixture buffer handling. The client-visible operation also includes TCP, request dispatch, buffered file I/O, and work in the client.

An encrypted 4 KiB READ reply contains 4,096 data bytes, an 80-byte SMB reply header and body prefix, and a 52-byte transform header. The resulting 4,228-byte transport payload exceeded the managed 4,096-byte batching threshold. An encrypted WRITE reply is only 132 transport payload bytes. The candidate at `2dc05a83e2cfa9febd86291eea3b1cc0a718d031` raised the threshold to 8,192 bytes. In an untimed 128-read trace, the baseline issued 128 four-byte sends and 128 4,228-byte sends. The candidate issued 128 4,232-byte sends. This trades a bounded copy for one fewer socket send per reply. [DirectTcpConnection.cs](../../src/Smb.Transport/DirectTcpConnection.cs)

Ten A/B pairs compared two managed Release builds with alternating start order. Every pair ran the encrypted 4 KiB workload from the Go comparison. The first five pairs also ran both encrypted 1 MiB cases. The ratio columns are medians of matched pairs. The observed ranges span periods of heavy concurrent host load.

| Payload | Operation | Baseline p99 µs, median (range) | Batched p99 µs, median (range) | Pairs with lower p99 | Batched / baseline MiB/s |
| --- | --- | ---: | ---: | ---: | ---: |
| 4 KiB | Read | 246 (170–919) | 198 (163–533) | 8/10 | 1.13 |
| 4 KiB | Write | 184 (151–940) | 198 (158–1,227) | 4/10 | 0.97 |
| 1 MiB | Read | 7,594 (6,352–12,302) | 7,307 (6,919–9,141) | 3/5 | 0.99 |
| 1 MiB | Write | 7,523 (6,400–8,299) | 7,522 (6,595–12,236) | 3/5 | 1.00 |

The median paired read p99 difference at 4 KiB was −24 µs, with differences from −740 to +134 µs. WRITE replies are already batched, and their paired differences ranged from −750 to +746 µs. The 1 MiB cases retained median throughput within 1% of baseline across the matched pairs. Their replies continue to use the direct payload send path.

A second run used six fresh A/B pairs per mode at 4 KiB. Encrypted read p99 was lower in four pairs, with a median paired difference of −3 µs. Signing-required read p99 was lower in five pairs, with a median paired difference of −26 µs. Median paired read throughput was 1.03× and 1.12× baseline respectively. Writes followed the read workload in the same process. Their p99 was higher in four of six encrypted pairs and five of six signing-required pairs. The median paired write throughput ratios were 0.90 and 0.94. The candidate passed signed and encrypted wire probes at both payload sizes.

A separate guard used fresh processes for the encrypted 4 KiB write-only and mixed workloads. Eight write-only pairs gave 1.01× baseline throughput and 1.02× baseline p99 by median paired ratio, with a wide p99 ratio range of 0.86–13.88. Eight mixed pairs gave 0.94× throughput (0.44–1.05×) and 1.14× p99 (0.89–6.43×). Mixed p99 increased in seven of eight pairs. The first write-only window completed eight pairs before a launcher error. A clean invocation repeated the write-only case and completed the mixed guard. The mixed-workload cost outweighs the separate-read improvement for this release, so the batching candidate was discarded.

## Mixed request workload

Each run used four sessions alternating writes and reads. Five pairs per mode covered 32,768, 4,096, and 280 operations per trial at 4 KiB, 64 KiB, and 1 MiB. The table reports medians and observed minimum–maximum. The 1 MiB p99 uses the third-slowest of 280 operations per trial.

| Mode | Payload | Go MiB/s | C# MiB/s | Go p99 µs | C# p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Encrypted | 4 KiB | 210 (72–226) | 153 (110–173) | 153 (137–1,828) | 236 (205–462) |
| Encrypted | 64 KiB | 447 (318–567) | 627 (470–703) | 2,142 (732–3,626) | 923 (731–2,721) |
| Encrypted | 1 MiB | 567 (532–601) | 826 (632–868) | 13,767 (11,149–29,388) | 9,373 (8,475–20,615) |
| Signing required | 4 KiB | 256 (199–272) | 198 (136–209) | 116 (111–295) | 183 (160–387) |
| Signing required | 64 KiB | 771 (568–933) | 815 (786–965) | 666 (465–1,523) | 684 (516–711) |
| Signing required | 1 MiB | 924 (840–1,009) | 1,177 (1,089–1,228) | 7,643 (6,670–9,817) | 6,025 (5,525–7,533) |

## Paired connection lifecycle

Each measured batch loaded 16 sessions, with four idle connections, four fragmented 96 KiB writes paused mid-frame, and eight pending directory notifications. All four writes resumed and verified exact data. All eight notifications completed and their replacements reached `STATUS_PENDING`. Each batch loaded 17 additional server socket descriptors and 12 share descriptors on both servers. Client-first teardown reached one additional socket for the listening server and zero share descriptors. Server-first teardown produced EOF on all 16 clients. Every stopped server reached zero additional sockets and zero share descriptors in all four pairs.

| Server | Warm heap B | Warm RSS KiB | Loaded heap delta B | Stopped heap delta B | Loaded RSS delta KiB | Stopped RSS delta KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Go | 420,728 | 12,788 | +1,292,352 to +1,298,192 | −32,584 to +27,416 | −1,668 to −224 | −980 to −12 |
| C# | 2,281,160 | 73,132 | +114,192 to +188,944 | +56 to +220,160 | +156 to +3,468 | +412 to +3,676 |

The samples include allocator and pool retention. The file-descriptor and EOF checks show observable cleanup, while the managed reachability fixture separately tracks the server, client and VFS objects it creates.

## Allocation, copy, and teardown budgets

Each framing row covers five fresh process runs. Go uses `net.Pipe` with a reusable receive slice and recorded zero heap bytes per frame for all three sizes. C# uses a 64 KiB pause and 32 KiB resume pipe and counts allocations from both ends. The 128 KiB fixture crosses the pause threshold. The two fixtures have different buffer ownership and scheduling, which affect allocation and time per frame.

| Managed payload or operation | Cancellation token | Allocated bytes per operation, median (range) | Budget |
| --- | --- | ---: | ---: |
| 256 B and 4 KiB frames | Default | 64.0 (64.0–64.0) | ≤96 |
| 256 B and 4 KiB frames | Supplied | 224.0 (224.0–224.0) | ≤256 |
| 128 KiB frame | Default | 594.4 (496.1–664.9) | ≤768 |
| 128 KiB frame | Supplied | 944.1 (944.1–944.1) | ≤1,152 |
| CMAC sign or verify, 256 B | | 24.0 (24.0–24.0) | ≤64 |

Go CMAC sign and verify each used 64 B and four allocations per call in every trial. Managed framing and CMAC stayed within budget in every trial. The large backpressured fixture took a median 19.74 µs per C# frame with the default token and 11.70 µs with the supplied token. Go's 128 KiB `net.Pipe` transfer took 2.81 µs per frame.

The managed buffer-identity probe reproduced the existing copy counts. The 256-byte stream send copied 256 payload bytes in one write. The 128 KiB stream send copied zero payload bytes and used two writes. The two coalesced frames leased all 768 bytes from the pipe with zero copies. Assembling a 4 KiB payload from two fragmented flushes copied 4,096 bytes. These counts cover transport-owned copies. Go's framer passes the original payload to the writer and fills its reusable receive slice through `io.ReadFull`.

The managed reachability fixture completed 20 measured drains. Every batch closed 12 VFS handles and 33 additional socket descriptors, and all 29 tracked objects became unreachable after collection. Drained managed heap deltas ranged from −531,416 to −123,216 bytes relative to the warmed process baseline. Every sample stayed within the 1 MiB heap growth budget.

The Release solution build and all nine offline test executables passed at `ef4969f`. The candidate also passed those tests, including a transport assertion that the complete encrypted 4 KiB frame went out in one write.

## Reproduce

The existing runners alternate order across fresh processes for transfers and components. The lifecycle runner alternates server order and teardown order on persistent server processes with fresh listeners and shares for each batch.

Set `cpus` to a list or range of logical CPUs available on the benchmark host.

```sh
revision=ef4969f688b15e4536988b8f0c69a05c2d2de836
taskset -c "$cpus" tests/performance/run-read-write.sh --encrypted "$go_server" "$go_client" "$revision"
taskset -c "$cpus" tests/performance/run-read-write.sh "$go_server" "$go_client" "$revision"
taskset -c "$cpus" tests/performance/run-lifecycle.sh "$go_server" "$revision"
taskset -c "$cpus" tests/performance/run-components.sh "$go_server" "$revision"
```

For the framing, copy, and fixture reachability results, build the managed snapshot in Release and run `Smb.Server.Tests.dll --measure-lifecycle` five times in fresh processes and `Smb.Transport.Tests.dll --measure-copies` once. Use the same affinity for the Go `BenchmarkPortFramedRoundTrip` comparison from the [framing instructions](README.md#framing-and-connection-lifecycle). Run each Go trial in a fresh process, alternating which implementation runs first.

The mixed workload uses the same driver, four authenticated sessions, and one outstanding operation per session. Pass `-operation mixed` with `-sign` against the `ntlm-auth` example or `-encrypt` against the `encrypted` example. Each worker writes at offset zero, reads the entire payload back, and checks every byte. Use 512, 64, and 8 warmup pairs per session, followed by 4,096, 512, and 35 timed pairs for 4 KiB, 64 KiB, and 1 MiB respectively. Alternate server order across five trials per mode using fresh processes and shares.

For batching A/B, build one managed host from the baseline and a second with the 8,192-byte threshold. Alternate which host starts first with a fresh process and share per trial. Use the same client counts, warmups and operations as the signed and encrypted transfer runners. For the follow-up with signing required, pass `-sign` against both managed `ntlm-auth` hosts. For the isolated write-only and mixed guard, use `-encrypt`, four clients, 512 warmup operations or pairs and 4,096 measured operations or pairs per client. Use `strace -f -s 0 -e trace=sendto,sendmsg,write,writev` around the encrypted host and an untimed single-client 128-operation 4 KiB read case to inspect the reply sends.
