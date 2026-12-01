# SMB read and write benchmark

[Performance and resource verification at `bc01904`](phase5-bc01904.md) measures signed 4 KiB latency, encrypted transfers, disk file cycles, transport allocations and copies, and connection teardown against the pinned Go server and the prior managed build.

[Phase 5 performance at `0cd490b`](phase5-0cd490b.md) compares signed and encrypted transfers and fresh-file CREATE, WRITE, and CLOSE cycles against pinned Go and the managed revision before the CREATE handle change.

[Phase 5 integrated validation at `151cda4`](phase5-151cda4.md) records allocation, copies, teardown, and signed and encrypted transfers against pinned Go and the pre-batching managed control.

[Phase 5 validation at `7e6e63c`](phase5-7e6e63c.md) compares the current release candidate with pinned Go and the previous managed baseline on the same CPU set.

[Phase 5 post-integration validation at `ef4969f`](phase5-ef4969f.md) records the paired transfer, framing, and lifecycle reruns, including CPU affinity and concurrent host load.

[Signing performance at `4ba87d8`](signing-4ba87d8.md) records the short-message CMAC optimization and its transfer controls against the starting managed revision and pinned Go.

[Signed 4 KiB transfers at `0378247`](signed-transfers-0378247.md) profiles the integrated server and measures small TCP frame writes under the default and required signing policies.

[Standalone client sequential I/O at `23a347e`](standalone-read-write-23a347e.md) compares the public `SmbFile.Read` and `Write` paths against `1ce3bd3` on one managed disk share.

[Local backend reads at `8f99ea7`](local-backend-read-8f99ea7.md) compares standalone reads and non-overlapping same-file copy against `b161bc7` on Linux.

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

## Encryption-required reads and writes

For the paired comparison of the two managed receive paths against pinned Go, see [encrypted transfers with the writable frame lease at `770423c`](encrypted-frame-lease-770423c.md).

```sh
tests/performance/run-read-write.sh --encrypted /path/to/go-smb-server /path/to/go-smb2 a9f0f279468503f68658b1c9907058a45c30b6b0
```

The five paired trials used the pinned Go `encrypted` example at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` with Go 1.26.0 and the C# `Smb.Host encrypted` mode at `a9f0f279468503f68658b1c9907058a45c30b6b0` with .NET SDK 10.0.114 and runtime 10.0.14. The same go-smb2 client at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`, built with Go 1.22.2, offered SMB 3.0.2 and authenticated via NTLMv2 as the examples' `WORKGROUP\alice` fixture account. Both servers ran on the same Linux 6.8.0-138-generic x86-64 host, an AMD Ryzen 9 7950X with 32 logical CPUs. The invoking user owned the fresh ext4 share directories and both server processes. Each server bound to an OS-assigned loopback port.

- The runner uses the same workload, warmups, timing and alternating trial order as the signed read/write comparison. Four sessions each make 4,096 sequential 4 KiB calls or 128 sequential 1 MiB calls per case. Every read checks the seeded payload, and the driver reads back and verifies the written bytes after each timed write phase. The timed client uses the normal socket path with wire recording disabled.
- The follow-up at `770423c` verified successive encrypted exchanges on the writable receive lease. Pinned go-smb2 wrote and read 4 KiB followed by 1 MiB on one open file. The combined 1,052,672-byte readback and independently read ext4 file both had SHA-256 `389b5b105d571b377520705376a04f78c2b422406ef226327d200e8b201824ac`. Four successive WRITE/READ pairs at each size also passed with signing and with encryption. These were correctness checks. The timing figures below belong to their recorded benchmark revisions.
- Before each set of timings, separate 4 KiB and 1 MiB probes read both directions of the Direct-TCP stream at the client socket. The negotiate reply showed SMB `0x0302` and server capabilities `0x00000044`. Successful session setup returned `0x0004`, requiring encryption for the authenticated session. Each isolated WRITE and READ call produced one `fd534d42` request and one `fd534d42` response, each with the session ID, flag `0x0001` and the expected original message length. The endpoints authenticated and decrypted the frames, and the driver matched every byte of the plaintext readback. All 20 probes passed.
- The runner first makes an untimed SMB 3.1.1 attempt against each server. The [Go fixture](Reference/encrypted_server_311.go) enables that ceiling through `WithDialect`, and the managed host uses `--dialect 0311`. Both returned a successful SMB `0x0311` negotiate, `STATUS_MORE_PROCESSING_REQUIRED` followed by `STATUS_SUCCESS` for session setup, and final session flags `0x0004`. With the pinned client in both pairings, the first encrypted TREE_CONNECT request was sent, the socket closed with EOF before a reply, and the client reached no file operations. The paired timings cover the working SMB 3.0.2 AES-128-CCM path.
- On the pinned Go server, the connection owns a reusable receive slice and opens transforms in place. At the revision used for these timings the managed server copied each encrypted frame into rented scratch, decrypted in place, then cleared and returned the scratch buffer. The current server decrypts inside the writable frame lease, which can reuse the socket reader’s storage or the buffer used to assemble a partial read. It clears the used bytes before releasing the frame. Both read into their response buffers and allocate a separate outbound transform. The Go seal copies the response into the new transform before encrypting in place. The managed seal passes the response and new ciphertext span separately to CCM. The timings cover the full client-visible path, including TCP, crypto and buffered filesystem I/O.

Each cell gives the median of five trials and the observed minimum and maximum in parentheses. Latency percentiles use the 16,384 operations at 4 KiB or 512 operations at 1 MiB from the four sessions in each trial. [Per-trial timings and wire observations](Results/encrypted-read-write-a9f0f27.txt)

| Operation | Payload | Server | MiB/s | p50 (µs) | p95 (µs) | p99 (µs) |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Read | 4 KiB | Go | 233.51 (223.70–238.10) | 61.17 (60.20–63.87) | 101.06 (99.11–105.89) | 148.15 (143.62–158.20) |
| Read | 4 KiB | C# | 210.15 (207.58–218.35) | 68.01 (65.89–69.19) | 105.10 (101.70–106.67) | 177.40 (164.12–185.80) |
| Write | 4 KiB | Go | 232.63 (227.31–237.62) | 62.36 (60.94–63.94) | 95.74 (92.58–96.96) | 147.84 (140.75–149.01) |
| Write | 4 KiB | C# | 236.21 (214.97–244.20) | 61.52 (59.50–66.23) | 91.49 (89.82–102.04) | 160.69 (151.37–185.56) |
| Read | 1 MiB | Go | 590.76 (572.89–623.95) | 5,962.30 (5,896.62–6,198.26) | 9,371.93 (8,606.30–9,575.83) | 11,098.33 (10,181.90–12,329.81) |
| Read | 1 MiB | C# | 995.42 (913.23–1,028.11) | 3,730.95 (3,597.95–3,972.95) | 5,079.10 (4,971.58–6,144.00) | 6,735.28 (6,181.61–7,029.22) |
| Write | 1 MiB | Go | 628.18 (606.88–631.93) | 6,038.99 (5,930.31–6,216.11) | 8,447.45 (8,334.84–8,866.07) | 9,658.16 (9,347.25–10,259.32) |
| Write | 1 MiB | C# | 915.71 (902.60–929.62) | 4,231.82 (4,194.76–4,305.63) | 5,153.92 (5,043.43–5,290.24) | 5,782.27 (5,437.39–6,553.86) |

Across matched trials, C# throughput at 1 MiB was 1.64× Go for reads and 1.47× for writes by median ratio. C# p99 at that size was 43% lower for reads and 40% lower for writes by median ratio. At 4 KiB, C# read throughput was lower in all five trials, write throughput was higher in three of five trials, and p99 was higher for both operations in all five trials.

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

## Component benchmarks

Run from this repository on Linux with Git, Go and the .NET 10 SDK. The runner extracts the pinned Go tree and the selected managed cryptography and wire projects from Git. The managed revision defaults to `HEAD`. It builds the [managed harness](Components/Program.cs) in Release. Set `cpu` to a logical CPU allowed by your Linux affinity mask.

```sh
taskset -c "$cpu" tests/performance/run-components.sh /path/to/go-smb-server 8c05e61b7c51776d3fdb7d949bd6ac1ee8be897f
```

The recorded run pinned both implementations to CPU 4 on an AMD Ryzen 9 7950X under Linux 6.8.0-138-generic x86-64. It used Go 1.26.0 at server revision `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and .NET SDK 10.0.114 with runtime 10.0.14. The runner executes the 11 original Go benchmarks and the corresponding managed workloads sequentially in five trials, alternating the order and starting fresh processes in each trial.

| Workload | Timed operation and buffer ownership |
| --- | --- |
| CCM seal | Seal a zero-filled 4 KiB payload for session 1 with a zero 16-byte AES key. Each call generates a random nonce and returns a newly allocated transform. |
| CCM open | Copy one prepared transform into a reusable buffer per iteration, then authenticate and decrypt its payload in place. |
| Server encryption and signing KDFs | Derive each SMB 3.0 key from a zero 16-byte session key. Go returns the first 16 bytes of its digest-backed slice. .NET returns a new 16-byte array. |
| CMAC sign and verify | Reuse a 256-byte packet with first byte `0xFE` and a zero 16-byte signing key. Sign includes resetting bytes 48 and 49 before each call. Verify starts with a signed packet. |
| Header encode and parse | Append a 64-byte READ response header with one credit, message ID 42 and session ID 1 to a reset 256-byte buffer. Parse a separate prepared READ header into a reused header instance. |
| READ response reservation | Reset a 64 KiB destination and initialize the 16-byte READ response body and 4 KiB zeroed payload. Go appends to and extends its slice. .NET returns a writable reservation from its buffer writer. The timed workload ends at the reservation. |
| UTF-16 decode and encode | Convert `hello-world-test.txt` between its string and 40 wire bytes. The result of decoding uses UTF-8 bytes in a Go string and UTF-16 code units in a .NET string. |

Go uses `testing.B.Loop` with a 300 ms target and `-benchmem`. The managed harness warms each operation with increasingly large batches, calibrates to roughly 300 ms and times one batch with `Stopwatch`. The runner defaults to `DOTNET_TieredCompilation=0` so the JIT compiles optimized code up front. Both exclude fixture creation. Go reports heap bytes and allocation counts per operation. The managed harness reports bytes allocated on the benchmark thread via `GC.GetAllocatedBytesForCurrentThread()`. The counters cover their respective runtime heaps. Object layout and allocator rounding affect reported bytes, and native allocations and retained memory require separate measurements.

The table shows medians of five trials. Parentheses give the minimum and maximum time per operation. Throughput uses decimal MB/s and appears for the workloads with an upstream byte count. The READ response rate measures repeated initialization of a hot buffer in memory. [Per-trial output](Results/components-8c05e61.txt)

| Benchmark | Go ns/op | C# ns/op | Go B/op | Go allocs/op | C# B/op | Go MB/s | C# MB/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Seal` | 9,311 (9,268–10,303) | 5,187 (4,701–5,312) | 4,976 | 8 | 4,208.06 | 439.90 | 789.65 |
| `Open` | 8,608 (8,481–11,515) | 3,434 (3,329–3,501) | 112 | 7 | 32 | 475.81 | 1,192.94 |
| `DeriveKey` | 347.5 (345.6–359.4) | 1,415.5 (1,242.9–1,450.0) | 568 | 9 | 264 | | |
| `Sign` | 285.2 (283.9–290.7) | 716.1 (652.6–755.8) | 64 | 4 | 24 | 897.48 | 357.48 |
| `Verify` | 294.0 (293.3–299.0) | 756.6 (670.2–786.2) | 64 | 4 | 24 | 870.88 | 338.38 |
| `DeriveSigningKey` | 345.8 (343.9–362.1) | 1,400.4 (1,238.1–1,458.9) | 544 | 11 | 264 | | |
| `HeaderEncode` | 4.63 (4.60–4.74) | 5.09 (4.98–5.19) | 0 | 0 | 0 | | |
| `HeaderParse` | 2.71 (2.68–2.73) | 3.60 (3.46–4.30) | 0 | 0 | 0 | | |
| `ReadResponseAlloc` | 30.70 (30.53–30.90) | 34.71 (34.47–51.67) | 0 | 0 | 0 | 133,435.13 | 118,022.96 |
| `UTF16FromBytes` | 53.39 (52.95–54.07) | 34.40 (33.00–65.34) | 24 | 1 | 176 | | |
| `UTF16ToBytes` | 23.48 (23.29–24.26) | 63.51 (61.74–114.13) | 48 | 1 | 64 | | |

### CPU affinity and header timings

Two additional five-trial runs used tiered compilation, with CPU 4 available in one run and CPUs 12–15 in the other. Each managed benchmark runs one operation loop on one thread, and the Go processes retain `-test.cpu=1`. With tiering enabled, the available CPU set materially affected header timings. [Single-CPU per-trial output](Results/components-8c05e61-tiered-1cpu.txt) · [Four-CPU per-trial output](Results/components-8c05e61-4cpu.txt)

| Median ns per operation | Go, one CPU | C#, one CPU | Go, four CPUs available | C#, four CPUs available |
| --- | ---: | ---: | ---: | ---: |
| Encode header | 4.67 | 53.97 | 4.78 | 3.67 |
| Parse header | 2.74 | 82.23 | 2.81 | 3.72 |

Both header operations allocated zero managed or Go heap bytes per operation in both runs. The difference across runtime configurations limits what single-CPU timings predict about a running server. To reproduce the four-CPU measurements, set `cpus` to four available logical CPUs and run `DOTNET_TieredCompilation=1 taskset -c "$cpus" tests/performance/run-components.sh /path/to/go-smb-server 8c05e61`.

### Filename conversion

At `ad91b3c` the wire decoder fills the final string directly. The little-endian encoder copies the input characters into the returned array when the name contains no surrogate code units. Both implementations produced identical bytes across all 65,536 input code units for decoding and every Unicode scalar value for encoding.

The table gives medians from five Release trials on CPUs 4–7 for `hello-world-test.txt` (40 wire bytes). The baseline was `186a92f` and the reference was Go `d07dc723`. Both .NET runs used `DOTNET_TieredCompilation=0`. [Per-trial results](Results/filenames-ad91b3c.txt)

| Operation | C# baseline ns/op | C# optimized ns/op | C# baseline B/op | C# optimized B/op | Go ns/op | Go B/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Decode | 32.96 | 21.71 | 176 | 64 | 56.51 | 24 |
| Encode | 61.48 | 7.54 | 64 | 64 | 23.96 | 48 |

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

The socket transport can combine a small header and payload in one write. An unwrapped `NetworkStream` can do the same. On a caller-supplied stream with observable write callbacks, the header and payload are delivered separately. A large contiguous stream payload goes directly from the caller buffer to the underlying stream after the header. Generic pipe writes copy each payload into pipe-owned memory. The receiver can lease complete frames without copying and uses a pooled, growing buffer when it needs to release partially read pipe data. The 128 KiB in-memory case crosses the configured pause threshold and is slower despite lower allocations. The loopback table measures the separate TCP path.

On Linux x64 with .NET 10, allocating 100,000 `SmbFileStat` records with a shared filename took 14,400,000 bytes at revision `005ed03`. Storing only the signed nanosecond remainder alongside each of the four `DateTimeOffset` values reduced that to 11,200,000 bytes. Both runs warmed up with 12,000 records, assigned each record to a static field and measured `GC.GetAllocatedBytesForCurrentThread()` around the allocation loop. All four timestamp properties recovered the input exactly for 65,541 signed nanosecond values covering both 64-bit limits, sub-tick values, and a fixed-seed random sample.

The lifecycle run warms four batches and measures four more batches of 16 SMB sessions. Four sessions are idle, four clients pause after sending the first 1 KiB of a 96 KiB write, and eight directory handles each have a pending change notification. The harness completes the writes, delivers a synthetic change, and queues a replacement notification on each directory before teardown. It alternates client disconnect before server dispose with server dispose before client disconnect. Linux socket descriptors come from `/proc/self/fd`. The VFS counts its open handles directly.

A measured Linux run held 33 additional socket descriptors and 12 VFS handles in each loaded batch. After teardown all four batches had zero additional socket descriptors and zero open handles. Every tracked server, client and VFS handle was unreachable after collection, 0 of 29 per batch. Managed heap changes after teardown ranged from −306,056 to +389,336 bytes relative to the warmed baseline. Full-heap measurements include shared runtime and pool retention. Results from one process run are observational and carry no timing or heap-growth pass threshold.

The pinned Go server passed its own disconnect, listener shutdown, and change notification tests. These use its goroutine counts and separate fixtures.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^Test(NoLeakOnDisconnect|NoLeakOnGracefulShutdown|ShutdownClosesListener|EndToEnd_ChangeNotify)$' -v ./smb/server
```

### Managed pending operations

Build a clean archive of a revision that includes the probes, then run the existing Linux Release lifecycle harness. Each trial starts a fresh process and alternates the two teardown orders within that process.

```sh
(
set -euo pipefail
revision=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git archive "$revision" | tar -x -C "$work"
dotnet build "$work/tests/Smb.Server.Tests/Smb.Server.Tests.csproj" -c Release \
    -p:RestoreLockedMode=true -p:SmbLifecycleProbes=true -o "$work/out"
for trial in 1 2 3 4 5; do
    dotnet "$work/out/Smb.Server.Tests.dll" --measure-lifecycle
done
)
```

The opt-in build observes the actual server-side Direct-TCP read tasks and `PendingNotification` records with weak references. The fixture matches the reads by client port and the notifications by port and acknowledged async ID. After each client's last complete request is acknowledged, the probe waits for an incomplete read on every connection. The loaded sample includes the four WRITEs whose remainders are still withheld. The harness verifies all four WRITE replies and all eight change deliveries, then waits for eight replacement notifications and 16 pending frame reads.

The harness verifies that the pending objects survive full collection while in use. It verifies collection of the 12 replaced reads and eight delivered notifications with the connections still active. The other four reads stay pending on their idle connections. A second check verifies collection of all 16 current reads and eight replacement notifications immediately following the first teardown step. In the client-first case the listener stays open for this check. In the server-first case each client observes EOF while the fixture still holds the client sockets open. The managed reachability checks fail with the identities of any surviving operations after a bounded collection retry. The reported socket descriptor counts, VFS counts and total heap bytes are separate measurements.

The standard build excludes the probes. Use the standard build for framing and heap comparisons.

At `958c7eb`, five fresh Linux x64 Release processes on CPUs 8–15 produced 20 measured batches, ten in each teardown order. All 560 observed read tasks and 320 notification records became unreachable at the expected stage. Each batch loaded 33 additional socket descriptors and 12 VFS handles. At the first teardown sample, client-first runs had one additional socket descriptor for the listener and server-first runs had 16 for the clients. VFS handle counts were zero at that point in both orders. The fully drained socket delta was zero in every batch. [Per-trial output](Results/pending-operations-958c7eb.txt)

All ten standard Linux Release test executables passed from a separate clean archive, and the standard server assembly contained no probe symbols. In a disposable diagnostic build that strongly rooted the final read tasks and notification records, the check reported all 24 retained objects after client disconnect.

### Paired lifecycle comparison

```sh
tests/performance/run-lifecycle.sh /path/to/go-smb-server 06e0b888ef142c611d11521f6e4cc6f82efb0570
```

The Linux runner builds clean Git snapshots of the pinned Go server and the selected managed revision, which defaults to `HEAD`. It uses one Go driver and a separate process for each server, with one server listening at a time. Each server warms four batches, then runs four measured batches with a fresh loopback listener and an empty disposable ext4 share for each batch in the recorded run. The runner alternates server order across measured pairs and balances client-first and server-first teardown. The recorded run used Go 1.26.0 at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and .NET SDK 10.0.114 with runtime 10.0.14 at `06e0b888ef142c611d11521f6e4cc6f82efb0570` on Linux 6.8.0-138-generic x86-64 with an AMD Ryzen 9 7950X and all 32 logical CPUs available. [Per-trial output](Results/lifecycle-06e0b88.txt)

Each batch mounts 16 guest SMB 3.0.2 sessions. Four stay idle, four open existing files, and eight each open a directory and queue `CHANGE_NOTIFY`. The writers send the Direct-TCP header and the first 1 KiB of each SMB WRITE frame, then pause for the loaded sample. After resuming, the driver checks all four 96 KiB acknowledgments and exact file contents. It adds a file locally in each watched directory, verifies all eight notifications, then waits for eight replacement requests to return `STATUS_PENDING`. The pinned Go server sets a 200 ms read deadline per frame. The runner resumes each write as soon as sampling finishes and checks successful completion without a timing budget.

With client-first teardown, the driver closes all client sockets and samples the server while its listener remains open. With server-first teardown, it cancels the Go serving context or disposes the managed server, waits for serving to finish and verifies EOF on all 16 client connections before closing client sockets. The last sample keeps the server process alive to observe retained memory across batches.

- **Heap** is Go `runtime.MemStats.HeapAlloc` after `runtime.GC()` or .NET `GC.GetTotalMemory(false)` after forced compacting collections and finalizer drain. Each includes the runtime heap used by the server and its fixture, including shared pools. The driver runs outside the sampled process.
- **RSS** is the server process's resident memory from `Rss` in `/proc/<pid>/smaps_rollup`, in KiB. It includes resident native memory and shared mappings. Heap and RSS are point-in-time observations without pass thresholds.
- **Sockets and handles** are open socket descriptors and descriptors whose targets are the disposable share or paths beneath it, counted in the server's `/proc/<pid>/fd`. The loaded handles are the four files and eight directory handles opened by the clients. Socket deltas use each server's warm baseline, which had zero sockets for Go and one for .NET. Descriptor counts and client EOF confirm observable cleanup. Individual read and notification objects are covered by the [managed pending-operation run](#managed-pending-operations).

All four measured batches on both servers loaded 17 additional server sockets and 12 share descriptors. Both client-first trials on each server reached one additional socket for the listener and zero share descriptors before shutdown. Every stopped server reached zero additional sockets and zero share descriptors. The memory ranges below are relative to each process's warmed baseline.

| Server | Loaded heap delta (B) | Stopped heap delta (B) | Loaded RSS delta (KiB) | Stopped RSS delta (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Go | +1,290,360 to +1,311,400 | −35,680 to +39,072 | −1,900 to +220 | −1,324 to +128 |
| C# | +113,480 to +671,800 | +276,512 to +690,224 | +148 to +1,048 | +736 to +1,420 |

## Buffer copies and budgets

```sh
dotnet run --project tests/Smb.Transport.Tests -c Release -- --measure-copies
```

The harness checks identities of buffers delivered to the stream and leased from the pipe. A payload presented in a different buffer counts as copied. The fragment fixture fits in one assembly buffer and is consumed in two flushes. The observations exclude the generated four-byte headers, writes into the fixture input pipe, and copies inside the OS, BCL, and socket stack.

| Boundary | Payload bytes | Baseline copied bytes | Copied bytes at `689d9e8` | Baseline stream writes | Stream writes at `689d9e8` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small wrapped-stream send | 256 | 256 | 0 | 2 | 2 |
| Large wrapped-stream send | 131072 | 131072 | 0 | 9 | 2 |
| Two coalesced borrowed pipe frames | 768 | 0 | 0 | | |
| Two fragments assembled behind pipe backpressure | 4096 | 4096 | 4096 | | |

On Linux at `689d9e8`, both the Socket constructor and an exact `NetworkStream` sent a 256-byte payload plus its four-byte header in one system call. [Stream comparison](../Smb.Transport.Tests/Reference/README.md)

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

At `919a0c0`, a Linux x64 Release comparison with `7640c16` used 1,536 ordinary filenames in one directory. Each pattern had 20 warmups and nine alternating pairs of 40 listings. Preserving byte-valued names added 24 allocated bytes per listing for both `*.txt` (1,536 matches) and `file-0768.txt` (one match). Median paired elapsed time increased by 1.0% and 1.3%, respectively. Each iteration verified the returned names and order.
