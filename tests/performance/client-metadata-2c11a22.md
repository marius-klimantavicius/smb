# Linux client metadata at 2c11a22

| Build | Revision |
| --- | --- |
| Pre-offset control | `67bc6c97c959d6d7bed4f97de35fce598c918f92` |
| Exact offsets | `2c11a221b604ea199198403868923cae3fb17bae` |
| Optimized exact offsets | `50ec311fd1293c373a5d87118de81ab4ce8d2cf5` |

The client console harness times the production CREATE metadata decoder used by `SmbShare.StatAsync`, the FILE_ALL_INFORMATION decoder used by `SmbFile.StatAsync`, and the QUERY_DIRECTORY response decoder. The 12,480-byte directory payload contains two skipped dot entries and 128 returned entries. One returned entry uses the pinned Go-derived Kolkata historical and transition vector. The other 127 and both stat fixtures use modern timestamps. Each process verifies the result before warmup and after timing, including every returned name, size, allocation, attributes, mode, signed Unix nanosecond timestamp and `DateTimeOffset` projection. The builds with exact offsets also check all four offsets, including null when TZ is unset and +05:21:10 before the Kolkata transition to +05:30.

Linux x64 6.8.0-138-generic on an AMD Ryzen 9 7950X, glibc 2.39-0ubuntu8.9, tzdata 2026e, .NET SDK 10.0.114 and runtime 10.0.14. Release builds ran on logical CPU 20 with tiered compilation disabled. TZDIR was unset throughout. The unset run used the host's Europe/Vilnius zone for managed projections. Five rounds rotated revision order and alternated zone order, using a fresh process for each revision and zone. The harness follows the component benchmark warmup and calibration, then measures one roughly 300 ms batch per operation with `Stopwatch` and `GC.GetAllocatedBytesForCurrentThread()`. Timer and allocation samples cover synchronous decoding. Fixture generation, validation, transport, native allocations, and retained memory are outside the samples.

## Results

Each cell gives the median µs/op and managed B/op across five processes. The [raw samples](Results/client-metadata-2c11a22.txt) include iteration counts and per-process timings.

| TZ | Decode operation | `67bc6c9` µs / B | `2c11a22` µs / B | `50ec311` µs / B |
| --- | --- | ---: | ---: | ---: |
| Unset | Share stat (CREATE) | 0.245 / 168 | 0.362 / 264 | 0.325 / 168 |
| Unset | File stat (QUERY_INFO) | 0.238 / 168 | 0.365 / 264 | 0.324 / 168 |
| Unset | 128-entry directory page | 32.84 / 23,752 | 48.70 / 36,040 | 32.74 / 23,752 |
| Asia/Kolkata | Share stat (CREATE) | 0.228 / 168 | 2.932 / 448 | 2.912 / 352 |
| Asia/Kolkata | File stat (QUERY_INFO) | 0.202 / 168 | 2.931 / 448 | 2.929 / 352 |
| Asia/Kolkata | 128-entry directory page | 27.68 / 23,752 | 377.07 / 59,592 | 93.52 / 23,936 |

`2c11a22` added 96 B per stat and about 48–54% decode time with TZ unset. With Kolkata verified, all three decode paths took 12.9–14.5 times as long as the control. The optimization restores the unset directory page to the control's time and managed allocation. In Kolkata it reduces page time by 75% and page allocation by 60%. The optimized Kolkata page still takes 3.38 times the control's time. Standalone Kolkata stat remains at about 2.9 µs, with 96 fewer managed bytes per decode than `2c11a22`.

The optimized decoder verifies the zone at the first returned entry of each directory response. Later pages and standalone stat calls capture the current selection again. It still resolves historical offsets per timestamp, and it still validates the zone file on each verification. `SmbFileStat` stores each timestamp in 16 bytes using UTC ticks, the projected minute offset, a signed nanosecond remainder, and the optional exact offset in seconds. TZif stores offsets as signed 32-bit seconds. [RFC 9636, section 3.2](https://www.rfc-editor.org/rfc/rfc9636.html#section-3.2)

The optimized Release client offline suite passed with TZ unset and with `TZ=Asia/Kolkata`. The timestamp checks cover transitions, signed limits, constructors, initializers, record copying, equality and `UpdateFrom`. The new page regression check covers managed-only TZ changes, restoring TZ while .NET retains a mismatched cached zone, and restoring the verified zone after clearing the cache. Records from earlier pages retain their original offsets.

## Reproduce

Use fresh directories to build all three client revisions with the same measurement source and fixture. The one-line entry point below gives all three builds the same startup path. The regular offline suite still uses its normal entry point.

```bash
set -euo pipefail
root=$(mktemp -d)
cpu=20
revisions=(67bc6c9 2c11a22 50ec311)
test_dir=tests/Smb.Client.Tests
for revision in "${revisions[@]}"; do
    target="$root/$revision"
    mkdir "$target"
    git archive "$revision" | tar -x -C "$target"
    git show "50ec311:$test_dir/MetadataMeasurements.cs" > "$target/$test_dir/MetadataMeasurements.cs"
    git show "2c11a22:$test_dir/Reference/file-times.tsv" > "$target/$test_dir/Reference/file-times.tsv"
    printf 'MetadataMeasurements.Run(args.Single());\n' > "$target/$test_dir/Program.cs"
    dotnet build "$target/$test_dir" -c Release --nologo
done

for round in 0 1 2 3 4; do
    zones=(unset Asia/Kolkata)
    if (( round % 2 )); then zones=(Asia/Kolkata unset); fi
    for zone in "${zones[@]}"; do
        for index in 0 1 2; do
            revision=${revisions[(round + index) % 3]}
            mode=exact-offset
            if [[ "$revision" == 67bc6c9 ]]; then mode=pre-offset; fi
            printf 'round=%s revision=%s\n' "$((round + 1))" "$revision"
            settings=(-u TZ -u TZDIR DOTNET_TieredCompilation=0)
            if [[ "$zone" != unset ]]; then settings+=("TZ=$zone"); fi
            env "${settings[@]}" taskset -c "$cpu" dotnet \
                "$root/$revision/$test_dir/bin/Release/net10.0/Smb.Client.Tests.dll" "$mode"
        done
    done
done
```
