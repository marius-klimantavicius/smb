# SMB read and write benchmark

The Go driver opens four SMB sessions with NTLMv2, creates one file per session, and alternates fixed-size writes and reads at offset zero. It verifies every read against the input bytes. It measures individual request latency and aggregate throughput including the end-of-run teardown. The same executable talks to both servers.

Build the driver from a checkout of `hirochachacha/go-smb2` at `82da9adcf15307deb147fbe4a0732d0e0b657e2c` with Go 1.22.2. Set `port_repo` to the absolute path of this repository before changing directory to the Go checkout.

```sh
go build -o /tmp/smb-read-write "$port_repo/tests/performance/GoReadWrite/main.go"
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

One paired loopback run used Linux x86-64 kernel 6.8.0-138, an AMD Ryzen 9 7950X, and the .NET 10.0.114 SDK. The two managed runs used the same host and server binaries with their respective transport and cryptography assemblies.

| Mode | Payload | Go MiB/s | Managed baseline MiB/s | Managed optimized MiB/s | Go p99 | Managed baseline p99 | Managed optimized p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Unsigned | 4 KiB | 286.0 | 73.8 | 183.7 | 122 µs | 340 µs | 227 µs |
| Unsigned | 64 KiB | 946.1 | 232.3 | 963.4 | 424 µs | 3.34 ms | 519 µs |
| Unsigned | 1 MiB | 1045.6 | 382.3 | 1186.3 | 6.16 ms | 17.48 ms | 8.53 ms |
| Client-required signing | 4 KiB | 275.0 | 72.8 | 185.3 | 128 µs | 321 µs | 169 µs |
| Client-required signing | 64 KiB | 912.0 | 219.5 | 922.5 | 450 µs | 3.37 ms | 486 µs |
| Client-required signing | 1 MiB | 1055.6 | 336.9 | 1226.3 | 6.70 ms | 17.15 ms | 8.45 ms |
| Required encryption | 4 KiB | 196.9 | 124.4 | 137.4 | 211 µs | 312 µs | 301 µs |
| Required encryption | 64 KiB | 521.0 | 605.2 | 653.5 | 827 µs | 823 µs | 810 µs |
| Required encryption | 1 MiB | 505.2 | 826.4 | 887.1 | 19.25 ms | 9.08 ms | 9.13 ms |

Scheduling, disk cache and TCP buffer state can change these single-run numbers. The workload measures loopback file transfer. Per-frame allocation, retained memory, queued notifications, and disconnect benchmarks remain separate release gates.
