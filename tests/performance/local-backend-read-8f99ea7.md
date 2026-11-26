# Local backend successful reads at `8f99ea7`

The comparison with `b161bc7` showed no meaningful latency regression on a warmed Linux x86-64 temporary file. The allocation measurement agreed in all 12 pairs. The 64 KiB read was slower in eight pairs, with a median increase of 0.25%. The other two median changes were within 0.16% of baseline. All three cases varied in both directions. [Raw trials](Results/local-backend-read-8f99ea7.txt)

| Operation | Baseline median ns/call | Candidate median ns/call | Median paired change | Paired change range | Managed B/call on both |
| --- | ---: | ---: | ---: | ---: | ---: |
| `IHandle.Read`, 4 KiB | 939.16 | 932.61 | −0.16% | −3.55% to +2.56% | 0 |
| `IHandle.Read`, 64 KiB | 2,378.67 | 2,381.66 | +0.25% | −3.66% to +0.77% | 0 |
| `CopyChunk`, 64 KiB | 22,051.11 | 22,066.40 | −0.02% | −4.20% to +4.99% | 2,200.03 |

Each paired change is `100 × (candidate ns/call ÷ baseline ns/call − 1)`. The runner alternates which revision runs first and starts a fresh process for each trial. It builds both Git snapshots in Release with .NET SDK 10.0.114. The local measurements used runtime 10.0.14 with tiered compilation disabled.

Both revisions use the same 128 KiB temp file. Each process warms up with 30,000 reads per size and 3,000 copies, then measures 200,000 reads at 4 KiB, 150,000 reads at 64 KiB, and 25,000 copies at 64 KiB. It reuses the open read handle and caller buffer within each batch. `CopyChunk` copies the first half of the file to the second half through the public backend API. The stopwatch and current-thread managed allocation counter cover the call loop. The runner checks every read count, poisons destinations before each batch, and checks the exact read bytes or both file halves after every batch, including warmup. [Measurement source](LocalBackendRead/Program.cs)

Both revisions passed the existing signed SMB 3.0.2 NTLMv2 loopback workflow. It reads 10 bytes from a real local-backend file and verifies the exact SMB response payload and on-disk bytes. The runner checks this case through `Smb.Server.Tests` after timing. [Authenticated fixture](../Smb.Server.Tests/StandaloneInformation.cs)

From the repository root on Linux with Git, `rg`, and the .NET 10 SDK:

```sh
tests/performance/run-local-backend-read.sh b161bc7 8f99ea7
```
