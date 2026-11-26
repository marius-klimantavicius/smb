# Standalone client sequential I/O at 23a347e

The baseline client was `1ce3bd3d893a122b660e02c8b7b09aa329eed539` and the integrated client was `23a347e989d0a99833a26d64a951ec495cbd9a4f`. The public synchronous `SmbFile.Read` and `Write` methods exercise the sequential position updates. Commit `15cb739` introduced volatile position access so standalone server copies can snapshot the destination position concurrently with other operations.

## Workload

Both Release clients connected to the same `Smb.Host ntlm-auth` instance built at `23a347e`. It exported a disposable ext4 share over an OS-assigned IPv4 loopback port. Every client process checked authenticated SMB 3.0.2 with signing required and encryption off. The dialer set only the NTLM initiator for the fixture account, leaving the credit cap at the default 128.

The runner preheated the host with both clients, then ran ten pairs, alternating which revision went first. Each sample used a fresh standalone client process with one connection and one operation in flight. For each payload size, the client warmed up with a byte-verified write and read of 8 MiB at 4 KiB or 32 MiB at 1 MiB. Each measured write started with a fresh file. The client closed and reopened it for the measured read, then checked the final positions, exact EOF, and every byte against the deterministic input. The stopwatch measured the synchronous transfer loops, including returned read-count checks. File setup, full byte comparisons, and teardown were outside timing. Write timings end at SMB acknowledgment and exercise buffered file I/O.

| Payload per call | Calls per operation per sample | Data per operation per sample |
| --- | ---: | ---: |
| 4 KiB | 16,384 | 64 MiB |
| 1 MiB | 128 | 128 MiB |

## Results

Throughput and paired change cells give the median and observed range. The change is `100 × (23a347e / 1ce3bd3 − 1)` computed within each pair. [Per-trial timings](Results/standalone-read-write-23a347e.txt)

| Workload | Baseline MiB/s | Integrated MiB/s | Paired change | Integrated faster |
| --- | ---: | ---: | ---: | ---: |
| 4 KiB read | 120.0 (113.2–122.9) | 120.0 (114.1–130.9) | +0.9% (−5.2% to +6.5%) | 5/10 |
| 4 KiB write | 90.3 (85.9–94.3) | 90.7 (88.0–91.8) | +0.7% (−4.8% to +4.4%) | 5/10 |
| 1 MiB read | 689.5 (609.4–710.0) | 703.9 (684.1–708.2) | +0.5% (−2.7% to +15.7%) | 5/10 |
| 1 MiB write | 440.7 (432.6–458.9) | 446.6 (441.6–455.6) | +1.1% (−1.5% to +3.6%) | 8/10 |

All four workloads had pairs in both directions. The two largest 1 MiB read gains coincided with the two slowest baseline reads at that size. The samples show small median changes in end-to-end throughput on this fixture and leave the isolated cost of position synchronization unresolved.

## Reproduction

The recorded run used Linux `6.8.0-138-generic` x86-64 on a Ryzen 9 7950X, .NET SDK `10.0.114`, and runtime `10.0.14` with default tiering. The host used CPUs 8–11 and the clients used CPUs 12–15, distinct physical cores on the same L3 cache. CPU affinity was set on the shared machine without reserving the cores.

```sh
SMB_HOST_CPUS=8-11 SMB_CLIENT_CPUS=12-15 \
  tests/performance/run-standalone-read-write.sh 1ce3bd3 23a347e
```

The [runner](run-standalone-read-write.sh) builds both clients from Git archives with the same [driver](StandaloneReadWrite/Program.cs). Use CPU lists available on your host or omit them to inherit affinity. The runner checks that the share is empty, waits for the host to exit, confirms that its loopback listener is closed, and removes the share and build directories.
