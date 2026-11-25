# SMB read and write benchmark

## Separate authenticated reads and writes

Run from this repository on Linux with Git, Go and the .NET 10 SDK. The Go checkouts must contain the commits pinned in the porting plan. The runner builds clean Git snapshots, starts one server at a time on an OS-assigned loopback port, and removes its temporary builds and shares at exit. The managed revision defaults to `HEAD`.

```sh
tests/performance/run-read-write.sh /path/to/go-smb-server /path/to/go-smb2 04f72a1dc5a1905985e5b5efbbb14787384a17d6
```

The recorded run used Linux 6.8.0-138-generic x86-64 on an AMD Ryzen 9 7950X with 32 logical CPUs and ext4 temporary shares. It built the Go `ntlm-auth` example at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0 and the C# `Smb.Host ntlm-auth` mode at `04f72a1dc5a1905985e5b5efbbb14787384a17d6` in Release with .NET SDK 10.0.114 and runtime 10.0.14. The same driver binary built with Go 1.22.2 and go-smb2 `82da9adcf15307deb147fbe4a0732d0e0b657e2c` uses the examples' synthetic `WORKGROUP\alice` account over NTLMv2.

- The runner starts fresh processes for each trial and alternates server order. Each server runs four cases in order, 4 KiB read, 4 KiB write, 1 MiB read, then 1 MiB write. A warmup with 512 operations per session at 4 KiB or 16 at 1 MiB precedes each timed case.
- Each case runs four concurrent authenticated sessions with one TCP connection, one file and one outstanding operation per session. The driver uses sequential, payload-aligned offsets, with 4,096 calls per session at 4 KiB and 128 at 1 MiB. The read phase uses files seeded over SMB before timing. The write phase starts with empty files and extends them through buffered writes.
- The driver verifies the exact length and every byte of each read against deterministic data containing a per-offset marker. After a write phase finishes, it reads back and checks every written range over SMB. It closes each handle, removes its file, unmounts the share and closes TCP. The pinned Go server's LOGOFF reply fails the Go client's signature check, so the driver ends sessions by disconnecting TCP.
- Each server run probes both payload sizes separately before timing. The driver inspects the negotiate response and the READ and WRITE headers in both directions. Each probe observed SMB 3.0.2, client and server security mode `0x0001` (signing enabled), session flags `0x0000` (authenticated and unencrypted), and one signed request and reply for each operation at the full payload size. The Go client also verifies the signatures of the replies.

Latency uses wall time around the client's `ReadAt` or `WriteAt` call, including client, loopback TCP and server processing. Aggregate payload throughput divides the total read or written bytes by elapsed wall time from releasing the four workers to the last worker finishing. That interval includes read comparisons and loop overhead. Setup, read seeding, write readback, the wire probe and teardown are outside the measured interval. The workload exercises warmed, buffered filesystem I/O and times writes through the SMB acknowledgment.

Throughput and latency columns show medians of five trials. Parentheses give the observed minimum and maximum. Each trial computes nearest-rank latency percentiles across all four sessions, with 16,384 calls at 4 KiB or 512 at 1 MiB. [Per-trial output](Results/read-write-04f72a1.txt)

| Operation | Payload | Server | MiB/s | p50 (µs) | p95 (µs) | p99 (µs) |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Read | 4 KiB | Go | 303.5 (276.4–317.1) | 48.1 | 71.3 | 106.8 (97.2–120.4) |
| Read | 4 KiB | C# | 260.7 (251.8–278.0) | 55.9 | 81.3 | 119.0 (107.2–132.4) |
| Write | 4 KiB | Go | 291.6 (258.2–304.0) | 49.8 | 75.1 | 108.7 (101.6–124.3) |
| Write | 4 KiB | C# | 278.8 (273.1–301.4) | 52.4 | 75.8 | 121.5 (115.4–137.3) |
| Read | 1 MiB | Go | 1,051.8 (1,034.8–1,072.2) | 3,406.3 | 5,030.9 | 6,063.4 (5,710.4–6,162.4) |
| Read | 1 MiB | C# | 1,415.7 (959.2–1,510.8) | 2,630.0 | 3,319.4 | 4,373.9 (3,909.6–7,314.0) |
| Write | 1 MiB | Go | 965.2 (915.4–1,001.6) | 3,859.9 | 5,423.6 | 6,088.6 (6,004.8–6,171.1) |
| Write | 1 MiB | C# | 1,187.8 (1,145.4–1,211.2) | 3,261.0 | 4,028.2 | 4,416.1 (4,213.3–4,787.9) |

## Historical mixed transfers

The original driver opens four SMB sessions with NTLMv2, creates one file per session, and alternates fixed-size writes and reads at offset zero. It verifies every read against the input bytes. It measures combined request latency and aggregate throughput including the end-of-run teardown. The same executable talks to both servers.

Build the original driver from a checkout of `hirochachacha/go-smb2` at `82da9adcf15307deb147fbe4a0732d0e0b657e2c` with Go 1.22.2. Set `port_repo` to the absolute path of this repository before changing directory to the Go checkout.

```sh
mixed_src=$(mktemp -d)
git -C "$port_repo" show b8f15a8a552b7b31a9ed9826e8f2d14e37855bfb:tests/performance/GoReadWrite/main.go > "$mixed_src/main.go"
GOTOOLCHAIN=go1.22.2 go build -o /tmp/smb-read-write "$mixed_src/main.go"
rm -r "$mixed_src"
```

Run the `ntlm-auth` or `encrypted` example from `sonroyaalmerol/go-smb-server` at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and the corresponding managed host mode, one at a time. Give each server an empty temporary directory and an unused loopback port.

```sh
GOTOOLCHAIN=go1.26.0 go run ./examples/ntlm-auth --addr 127.0.0.1:1445 --dir "$share_dir"
dotnet run --project src/Smb.Host -c Release -- ntlm-auth --addr 127.0.0.1:1445 --dir "$share_dir"
```

Run the following from a separate shell after each server starts. Repeat with `-sign` for client-required signing. To measure required encryption, use `encrypted` for both servers and omit `-sign`.

```sh
/tmp/smb-read-write -addr 127.0.0.1:1445 -size 4096 -count 250
/tmp/smb-read-write -addr 127.0.0.1:1445 -size 65536 -count 250
/tmp/smb-read-write -addr 127.0.0.1:1445 -size 1048576 -count 35
```

The pinned Go client signs unencrypted requests for this authenticated user under both the default policy and the signing-required policy. The flag changes the negotiated requirement.

One paired loopback run used Linux x86-64 kernel 6.8.0-138, an AMD Ryzen 9 7950X, and the .NET 10.0.114 SDK. The two managed runs used the same host and server binaries with their respective transport and cryptography assemblies.

| Mode | Payload | Go MiB/s | Managed baseline MiB/s | Managed optimized MiB/s | Go p99 | Managed baseline p99 | Managed optimized p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Default signing policy | 4 KiB | 286.0 | 73.8 | 183.7 | 122 µs | 340 µs | 227 µs |
| Default signing policy | 64 KiB | 946.1 | 232.3 | 963.4 | 424 µs | 3.34 ms | 519 µs |
| Default signing policy | 1 MiB | 1045.6 | 382.3 | 1186.3 | 6.16 ms | 17.48 ms | 8.53 ms |
| Client-required signing | 4 KiB | 275.0 | 72.8 | 185.3 | 128 µs | 321 µs | 169 µs |
| Client-required signing | 64 KiB | 912.0 | 219.5 | 922.5 | 450 µs | 3.37 ms | 486 µs |
| Client-required signing | 1 MiB | 1055.6 | 336.9 | 1226.3 | 6.70 ms | 17.15 ms | 8.45 ms |
| Required encryption | 4 KiB | 196.9 | 124.4 | 137.4 | 211 µs | 312 µs | 301 µs |
| Required encryption | 64 KiB | 521.0 | 605.2 | 653.5 | 827 µs | 823 µs | 810 µs |
| Required encryption | 1 MiB | 505.2 | 826.4 | 887.1 | 19.25 ms | 9.08 ms | 9.13 ms |

Scheduling, disk cache and TCP buffer state can change these single-run numbers. The workload measures loopback file transfer.

## Framing and connection lifecycle

Run the managed measurements from this repository.

```sh
dotnet run --project tests/Smb.Server.Tests -c Release -- --measure-lifecycle
```

For the Go framing comparison, copy `Reference/transport_bench_test.go` into `smb/transport` in a temporary writable copy of the pinned Go server checkout. Run the benchmark from that checkout.

```sh
GOTOOLCHAIN=go1.26.0 go test -run '^$' -bench '^BenchmarkPortFramedRoundTrip$' -benchtime=300ms -benchmem ./smb/transport
```

Each managed frame crosses a 64 KiB pause / 32 KiB resume pipe. The process-wide allocation counter includes both endpoints, with separate runs for a caller-supplied cancellation token and the default token. The Go test uses both ends of `net.Pipe` and counts allocations after the receiver has allocated its reusable buffer. The implementations have different task scheduling and buffer ownership semantics.

| Payload | Caller cancellation | Go allocated B/frame | Managed baseline B/frame | Managed optimized B/frame | Go µs/frame | Managed baseline µs/frame | Managed optimized µs/frame |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B | Default | 0 | 392 | 64 | 0.97 | 1.96 | 1.37 |
| 256 B | Supplied | | 424 | 224 | | 1.27 | 0.99 |
| 4 KiB | Default | 0 | 392 | 64 | 0.98 | 1.39 | 0.81 |
| 4 KiB | Supplied | | 424 | 224 | | 1.50 | 1.00 |
| 128 KiB | Default | 0 | 1109 | 496 | 2.84 | 10.00 | 20.34 |
| 128 KiB | Supplied | | 1064 | 944 | | 10.03 | 18.07 |

The optimized transport copies small stream frame bytes into one contiguous pipe write. A large stream payload goes directly from the caller buffer to the underlying stream after the header. Generic pipe writes copy each payload into pipe-owned memory. The receiver can lease complete frames without copying and uses a pooled, growing buffer when it needs to release partially read pipe data. The 128 KiB in-memory case crosses the configured pause threshold and is slower despite lower allocations. The loopback table measures the separate TCP path.

On Linux x64 with .NET 10, allocating 100,000 `SmbFileStat` records with a shared filename took 14,400,000 bytes at revision `005ed03`. Storing only the signed nanosecond remainder alongside each of the four `DateTimeOffset` values reduced that to 11,200,000 bytes. Both runs warmed up with 12,000 records, assigned each record to a static field and measured `GC.GetAllocatedBytesForCurrentThread()` around the allocation loop. All four timestamp properties recovered the input exactly for 65,541 signed nanosecond values covering both 64-bit limits, sub-tick values, and a fixed-seed random sample.

The lifecycle run warms four batches and measures four more batches of 16 SMB sessions. Four sessions are idle, four clients pause after sending the first 1 KiB of a 96 KiB write, and eight directory handles each have a pending change notification. The harness completes the writes, delivers a synthetic change, and queues a replacement notification on each directory before teardown. It alternates client disconnect before server dispose with server dispose before client disconnect. Linux socket descriptors come from `/proc/self/fd`. The VFS counts its open handles directly.

A measured Linux run held 33 additional socket descriptors and 12 VFS handles in each loaded batch. After teardown all four batches had zero additional socket descriptors and zero open handles. Every tracked server, client and VFS handle was unreachable after collection, 0 of 29 per batch. Managed heap changes after teardown ranged from −306,056 to +389,336 bytes relative to the warmed baseline. Full-heap measurements include shared runtime and pool retention. Results from one process run are observational and carry no timing or heap-growth pass threshold.

The pinned Go server passed its own disconnect, listener shutdown, and change notification tests. These use its goroutine counts and separate fixtures.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^Test(NoLeakOnDisconnect|NoLeakOnGracefulShutdown|ShutdownClosesListener|EndToEnd_ChangeNotify)$' -v ./smb/server
```

## Buffer copies and budgets

```sh
dotnet run --project tests/Smb.Transport.Tests -c Release -- --measure-copies
```

The harness checks identities of buffers delivered to the stream and leased from the pipe. A payload presented in a different buffer counts as copied. The fragment fixture fits in one assembly buffer and is consumed in two flushes. The observations exclude the generated four-byte headers, writes into the fixture input pipe, and copies inside the OS, BCL, and socket stack.

| Boundary | Payload bytes | Baseline copied bytes | Optimized copied bytes | Baseline stream writes | Optimized stream writes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small stream send | 256 | 256 | 256 | 2 | 1 |
| Large stream send | 131072 | 131072 | 0 | 9 | 2 |
| Two coalesced borrowed pipe frames | 768 | 0 | 0 | | |
| Two fragments assembled behind pipe backpressure | 4096 | 4096 | 4096 | | |

The paired baselines support the following performance budgets for this workload. Allocation budgets allow for pooled asynchronous pipe bookkeeping and scheduling variation. The release runner reports timings without enforcing a time-based CI threshold.

| Measurement | Budget |
| --- | ---: |
| 256 B and 4 KiB managed framing with the default token | ≤96 allocated B/frame |
| 256 B and 4 KiB managed framing with caller cancellation | ≤256 allocated B/frame |
| 128 KiB backpressured managed framing with the default token | ≤768 allocated B/frame |
| 128 KiB backpressured managed framing with caller cancellation | ≤1152 allocated B/frame |
| 256 B managed CMAC sign or verify | ≤64 allocated B/message |
| VFS handles and reachable fixture objects after each warm drain | 0 |
| Additional socket descriptors after each warm drain on Linux | 0 |
| Process managed heap increase after each warm drain | ≤1 MiB from the warmed baseline |

At revision `c043360`, a fresh Linux x64 Release run measured 64 B/frame for 256 B and 4 KiB frames with the default token and 224 B/frame with caller cancellation. The 128 KiB frames measured 664 B/frame and 944 B/frame respectively. All four measured teardown batches drained their 12 open VFS handles and 33 additional socket descriptors, with zero of 29 tracked fixture objects reachable. The largest post-drain heap increase above the warmed baseline was 101,408 bytes.

## Local directory listings

On Linux x64 with .NET 10, ten Release listings of 3,000 empty files under a share's `nested` directory followed three warmups. The `*` pattern matched all files. Preparing the path components once and refreshing their attributes at each match reduced allocation from 6,408,983 to 986,527 bytes per listing and elapsed time from 41.3 to 31.7 ms. The `0001.txt` pattern matched one file and fell from 530,852 to 386,636 bytes and from 10.2 to 6.5 ms. The comparison used the same directory, client process architecture and clock. The earlier eager scan measured about 8 ms for the wildcard, but returned stale Unix metadata when a file changed during enumeration. Both versions in the paired measurement perform fresh path and directory identity checks.
