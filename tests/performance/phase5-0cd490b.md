# Phase 5 performance at `0cd490b`

The managed candidate was `0cd490bb47b7e583ce56349e00501523975775e9`. The managed control was `aac17058fdd55ced7e97bb6089bb944708aba8a3`, the parent of the change that keeps the original CREATE descriptor. The only production source changes between these managed revisions are in `LocalBackend.cs`. The Go server was `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` built with Go 1.26.0. All servers used the same transfer driver built with Go 1.22.2 against go-smb2 `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. The managed builds used .NET SDK 10.0.114, runtime 10.0.14 and Release configuration. [Per-trial measurements and host activity](Results/phase5-0cd490b.txt)

## Allocation, copies, and teardown

Five fresh processes ran the standard framing and lifecycle fixture. A process measured 10,000 frames per token at 256 B and 4 KiB and 2,000 at 128 KiB. The managed allocation counter covers both ends of a backpressured pipe. The Go `net.Pipe` fixture uses a reusable receive slice and reported zero B/frame at all three sizes in all five trials.

| Managed workload | Allocated bytes, median (range) | Budget |
| --- | ---: | ---: |
| 256 B and 4 KiB frames, default token | 64.0 | ≤96 |
| 256 B and 4 KiB frames, caller token | 224.0 | ≤256 |
| 128 KiB frames, default token | 561.6 (496.1–698.4) | ≤768 |
| 128 KiB frames, caller token | 944.1 | ≤1,152 |
| 256 B CMAC sign or verify | 0.0 | ≤64 |

The Go CMAC sign and verify trials each used 64 B and four allocations per message. The managed copy fixture counted 256 B copied in one stream write for a 256 B frame, and zero payload bytes copied in two stream writes for a 128 KiB frame. It counted zero copies across two coalesced reads totaling 768 B and 4,096 bytes copied for a fragmented 4,096 B read.

All 20 standard measured drains moved from 33 extra sockets and 12 open VFS handles to zero of each. No tracked fixture remained reachable after collection in any drain (0 of 29 per batch). Post-drain heap changes of −541,048 to −119,632 B stayed within the 1 MiB budget above the warmed baseline. Five opt-in runs measured 20 additional drains, ten in each teardown order. All 560 sampled read tasks and 320 sampled notification records became unreachable at the expected stage. After the first teardown step, each batch had zero VFS handles with either one listener socket after client disconnect or 16 client sockets after server dispose.

All four paired disk lifecycle batches passed on each server. Every batch loaded 17 extra sockets and 12 share descriptors. Client-first teardown reached one extra listener socket and zero share descriptors. Server-first teardown produced EOF on all 16 clients. Every stopped server returned to zero additional sockets and share descriptors. The stopped heap changed by +143,688 to +211,760 B on C# and −32,888 to +23,416 B on Go relative to each warmed baseline. The managed server, transport and VFS suites, the four pinned Go lifecycle tests, and the 12-case CREATE disposition replay against both the Go and managed disk servers passed.

## Disk CREATE, WRITE, and CLOSE

Four authenticated sessions each created 1,024 fresh files using required signing at SMB 3.0.2. Each cycle sent CREATE, attempted one 4 KiB WRITE at offset zero, and closed the handle. The writable case used `FILE_OVERWRITE_IF` on an absent name and verified every byte after CLOSE. The exclusive case used `FILE_CREATE`, checked the WRITE permission error exposed by the pinned client, then verified that each closed file was empty. The separate disposition replay checked the exact on-wire NTSTATUS, including `FILE_SUPERSEDE`. Both cycle cases verified lengths and removed the files outside the measured interval. The interval starts when four synchronized clients begin the first cycle and ends when the last finishes. Phase latencies include the loopback client call and server execution.

A separate untimed `strace -f -y -e trace=openat,close,pwrite64` run used one client and two cycles per case. On both managed builds a writable cycle used one successful opening `openat`, one `pwrite64` of 4,096 B and one measured `close`. For the exclusive cycle the control created with `O_RDWR|O_CREAT|O_EXCL`, closed that descriptor and reopened with `O_RDONLY`. The candidate kept the original descriptor through CLOSE, and both managed builds rejected WRITE before a `pwrite64` call. Pinned Go opened the exclusive file with `O_RDONLY|O_CREAT|O_EXCL` and its `pwrite64` returned `EBADF`, which it reported over SMB as access denied. The opens from post-cycle readback and removal occur after the measured CLOSE.

The table shows median paired ratios for quieter runs. Parentheses give the range across those pairs. All six managed pairs qualified for each case. Five writable pairs and all six exclusive pairs against Go qualified.

| Disk cycle | Candidate/control cycles/s | Candidate/control p99 | Candidate/Go cycles/s | Candidate/Go p99 |
| --- | ---: | ---: | ---: | ---: |
| `FILE_OVERWRITE_IF` and successful WRITE | 1.012× (0.969–1.034×) | 0.991× (0.865–1.081×) | 0.407× (0.382–0.411×) | 2.490× (2.319–2.541×) |
| `FILE_CREATE` and denied WRITE | 1.062× (1.052–1.146×) | 0.920× (0.863–0.958×) | 0.543× (0.541–0.579×) | 1.833× (1.674–1.986×) |

The writable cycle stayed within 3.4% of the managed control's throughput in every pair. The exclusive cycle improved throughput and p99 in all six managed pairs. Its median CREATE and CLOSE latencies fell by 10% and 9% respectively. Pinned Go led both cycle workloads. In the writable workload the candidate's paired median phase p99 was 3.42× Go for CREATE, 1.04× for WRITE, and 3.80× for CLOSE. The managed control had a comparable full-cycle gap versus Go. The cycle timings cover Linux ext4 and leave `FILE_SUPERSEDE` timing unmeasured.

## Transfer workload and contention

The benchmark host was Linux 6.8.0-138-generic x86-64 on a Ryzen 9 7950X. It used disposable ext4 shares and a loopback TCP listener. Server and client processes inherited CPUs 8–15, eight physical cores sharing one L3 cache. CPUs 24–31 are their SMT siblings. Other verification jobs could use these CPUs. One-second `mpstat` and `pidstat` monitoring ran on CPU 1. The process cgroup had unlimited CPU quota and its throttle count stayed at zero.

Each trial ran Go, managed control, and candidate in one of the six possible orders, with a new server process and share for each variant. Four NTLMv2 sessions ran one operation at a time per connection. The ordinary transfer workload verified all read payloads and read back all writes. Setup, warmup, verification of writes, and cleanup were outside the transfer timer. Mixed transfers alternate WRITE and READ at offset zero. Wire probes verified SMB 3.0.2 signed READ and WRITE traffic or CCM transforms in both directions at 4 KiB and 1 MiB before timing.

The runner sampled `/proc/stat` before each measured driver invocation and started after a one-second sample with host non-idle at most 20%, assigned CPUs at most 15%, and SMT siblings at most 10%. It waited up to 12 seconds and kept the attempt if the load stayed higher. The second sample covered the whole driver invocation, including setup and verification. A quieter pair required both invocations to pass the start guard and average at most 30% host non-idle and 15% SMT-sibling non-idle. Non-idle includes I/O wait. Assigned-CPU activity includes the benchmark itself.

The allocation and reachability window overlapped compiler activity that reached 810% CPU and a QEMU process that reached 192%, both expressed in units of one logical CPU. The production-mode allocation and reachability checks remained within their budgets. Per-component elapsed times describe this shared-host run.

| Window | Host non-idle %, median (range) | CPUs 8–15 non-idle % | SMT sibling non-idle % |
| --- | ---: | ---: | ---: |
| Framing, copies and reachability | 42.1 (11.7–90.2) | 36.6 (9.8–91.5) | 40.5 (4.6–91.3) |
| Paired lifecycle | 25.5 (12.0–43.6) | 31.3 (5.8–98.9) | 14.2 (2.0–29.8) |
| Components | 24.5 (13.8–45.6) | 28.4 (17.2–46.6) | 16.7 (4.4–45.7) |
| Disk cycles | 10.4 (2.5–48.3) | 23.2 (1.0–57.0) | 1.9 (0.1–51.5) |
| Required signing transfers | 7.3 (1.0–29.5) | 16.4 (0.1–51.1) | 1.0 (0.0–21.3) |
| Required encryption transfers | 5.8 (0.6–33.6) | 16.1 (0.4–50.4) | 0.6 (0.0–23.4) |
| Focused signing repeat | 4.5 (0.8–10.1) | 14.3 (0.9–30.2) | 0.4 (0.0–8.6) |
| Focused encryption repeat | 4.5 (1.0–12.0) | 14.1 (1.9–40.8) | 0.4 (0.0–2.1) |
| Same-build signed read control | 4.7 (0.9–9.4) | 13.6 (1.4–29.2) | 0.5 (0.0–2.5) |

## Transfer results

All 126 signed and 126 encrypted measurements in the main transfer windows completed with successful validation. The two SMB 3.1.1 encryption probes negotiated `0x0311` and completed session setup with encrypted-session flags `0x0004`. The pinned client reached EOF on the first encrypted TREE_CONNECT for both servers. The encrypted timing and exact readback results cover SMB 3.0.2 AES-128-CCM.

Each cell gives the median of the quieter pairs as candidate/reference throughput and p99 ratios. Throughput ratios above 1.00 and p99 ratios below 1.00 favor the candidate. The evidence includes the range and number of qualifying pairs for each metric.

| Mode | Workload | Against Go, throughput / p99 | Against prior C#, throughput / p99 |
| --- | --- | ---: | ---: |
| Signed | 4 KiB read | 0.895× / 1.175× | 1.036× / 0.965× |
| Signed | 4 KiB write | 0.918× / 1.150× | 0.994× / 1.004× |
| Signed | 4 KiB mixed | 0.966× / 1.126× | 0.983× / 1.001× |
| Signed | 64 KiB mixed | 1.109× / 1.021× | 1.001× / 0.986× |
| Signed | 1 MiB read | 1.381× / 0.665× | 1.013× / 0.990× |
| Signed | 1 MiB write | 1.153× / 0.849× | 0.999× / 1.009× |
| Signed | 1 MiB mixed | 1.225× / 0.889× | 0.992× / 1.029× |
| Encrypted | 4 KiB read | 0.858× / 1.218× | 0.992× / 1.008× |
| Encrypted | 4 KiB write | 0.958× / 1.122× | 1.005× / 0.986× |
| Encrypted | 4 KiB mixed | 1.006× / 1.106× | 0.990× / 1.017× |
| Encrypted | 64 KiB mixed | 1.342× / 0.915× | 1.014× / 1.010× |
| Encrypted | 1 MiB read | 1.602× / 0.597× | 1.021× / 0.975× |
| Encrypted | 1 MiB write | 1.436× / 0.686× | 0.997× / 0.998× |
| Encrypted | 1 MiB mixed | 1.491× / 0.687× | 0.994× / 0.980× |

Go had lower median p99 for the 4 KiB workloads. The candidate led at 1 MiB by median in all transfer workloads, with throughput of 1.15–1.60× Go and p99 ratios of 0.60–0.89×. Across the 14 workloads, the median paired candidate/control throughput ratios were 0.983–1.036× and p99 ratios were 0.965–1.029×. One encrypted 1 MiB write pair exceeded the contention criterion because candidate SMT-sibling non-idle rose to 18.3%. That pair produced 0.884× control throughput and 1.296× control p99. All attempts are in the evidence.

### Focused repeats

The first signed 1 MiB read window included one candidate/control pair at 0.678× throughput and 1.722× p99 despite low sampled activity. Six quieter repeats narrowed the throughput range to 0.978–1.011×. The candidate p99 was higher in five of those six repeats. The 1 MiB mixed workload used 280 timed operations per trial, so its p99 is the third-slowest operation. Its signed p99 changed direction across the quiet repeats.

| 1 MiB workload | Quieter pairs / attempts | Candidate/control throughput, median (range) | Candidate/control p99, median (range) |
| --- | ---: | ---: | ---: |
| Signed read | 6 / 6 | 0.991× (0.978–1.011×) | 1.079× (0.904–1.168×) |
| Signed mixed | 6 / 6 | 0.978× (0.874–1.014×) | 1.192× (0.582–1.364×) |
| Encrypted write | 4 / 4 | 0.992× (0.955–1.051×) | 0.998× (0.825–1.194×) |
| Encrypted mixed | 4 / 4 | 1.032× (0.986–1.135×) | 0.893× (0.754–1.149×) |

The quieter encrypted repeats put the median 1 MiB write rate and p99 near the control. Encrypted mixed throughput and p99 ratios also changed direction across pairs.

The signed 1 MiB read calibration ran the same `aac1705` server build under both managed labels. All six pairs qualified. Throughput ratios ranged from 0.970× to 1.035× with a 1.011× median. The p99 ratios ranged from 0.853× to 1.174× with a 0.952× median. The same-build range covers the candidate/control p99 range from the quieter read repeat. A change in signed 1 MiB read p99 remains inconclusive given that spread and the direction change between windows. A change in signed mixed p99 is also inconclusive given its small sample and spread. The allocation, copy, teardown, and writable disk cycle findings passed their checks.

## Reproduce

Set `cpus` to one logical CPU per selected physical core on the benchmark host. The paired runner requires each selected core to have an SMT sibling outside that CPU set.

From the repository root, give `go_server` and `go_client` the absolute paths to local Git repositories that contain the pinned revisions.

```sh
set -e
repo=$PWD
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for variant in candidate control; do
    revision=0cd490b
    [ "$variant" = candidate ] || revision=aac1705
    mkdir "$work/$variant"
    git archive "$revision" | tar -x -C "$work/$variant"
    dotnet build "$work/$variant/src/Smb.Host/Smb.Host.csproj" -c Release \
        -p:RestoreLockedMode=true -o "$work/$variant-host"
done
mkdir "$work/go-server" "$work/go-client"
git -C "$go_server" archive d07dc723a2926177b4bc20c806d95cb2c3b1c70a | tar -x -C "$work/go-server"
git -C "$go_client" archive 82da9adcf15307deb147fbe4a0732d0e0b657e2c | tar -x -C "$work/go-client"
(
    cd "$work/go-server"
    GOTOOLCHAIN=go1.26.0 go build -mod=readonly -trimpath -o "$work/go-signed" ./examples/ntlm-auth
    GOTOOLCHAIN=go1.26.0 go build -mod=readonly -trimpath -o "$work/go-encrypted" ./examples/encrypted
    GOTOOLCHAIN=go1.26.0 go build -mod=readonly -trimpath -o "$work/go-311" "$repo/tests/performance/Reference/encrypted_server_311.go"
)
(
    cd "$work/go-client"
    GOTOOLCHAIN=go1.22.2 go build -mod=readonly -trimpath -o "$work/client" "$repo"/tests/performance/GoReadWrite/*.go
)
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" --mode signed --group disk
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" --mode signed
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" --mode encrypted --probe-311
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" \
    --mode signed --first-trial 7 --case read:1048576 --case mixed:1048576
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work" \
    --mode encrypted --first-trial 9 --trials 4 --case write:1048576 --case mixed:1048576

mkdir "$work/same-build"
for executable in go-signed client; do
    ln -s "$work/$executable" "$work/same-build/$executable"
done
for variant in control-host candidate-host; do
    ln -s "$work/control-host" "$work/same-build/$variant"
done
taskset -c "$cpus" python3 -u tests/performance/run-phase5-pairs.py "$work/same-build" \
    --mode signed --case read:1048576

taskset -c "$cpus" tests/performance/run-lifecycle.sh "$go_server" 0cd490b
taskset -c "$cpus" tests/performance/run-components.sh "$go_server" 0cd490b
```

Run the standard and `-p:SmbLifecycleProbes=true` Release builds of `Smb.Server.Tests.dll --measure-lifecycle` in five fresh processes each. Alternate the standard build with five runs of the pinned Go framing benchmark. For the copy check use the standard Release build of `Smb.Transport.Tests.dll --measure-copies`. Reuse the standard Release test host for the disk disposition comparison. [Framing and lifecycle commands](README.md#framing-and-connection-lifecycle) · [CREATE disposition fixture](../Smb.Server.Tests/Reference/README.md#regular-file-create-dispositions)
