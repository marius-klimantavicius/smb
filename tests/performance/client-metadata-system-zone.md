# Standalone client metadata with the Linux system time zone

The Release client harness decodes the CREATE response for share stat, FILE_ALL_INFORMATION for open-handle stat, and a QUERY_DIRECTORY page with 128 returned entries. Each process checks the public metadata fields, the managed timestamp projection, and the expected exact offsets before and after timing. The directory payload mixes modern times with the historical Kolkata transition and includes two skipped dot entries. The control at `b2b1f860ab4ecf71777783d0657c46ab3b8481bd` returns null exact offsets for both settings.

The measurements used .NET SDK 10.0.114 and runtime 10.0.14, glibc 2.39-0ubuntu8.9, and tzdata 2026e on Linux 6.8.0-138-generic x86-64. Five rounds alternated process and setting order on logical CPU 20 of an AMD Ryzen 9 7950X with tiered compilation disabled. Each sample is a roughly 300 ms batch in a fresh process after warmup. Bubblewrap provided a private `/etc` with a symlink to Kolkata zoneinfo for each process. The timer and allocation counter cover synchronous decoding after verification first runs. [Raw samples](Results/client-metadata-system-zone.txt)

| `TZ` | Decode operation | Control µs/op | Candidate µs/op | Managed B/op, both builds |
| --- | --- | ---: | ---: | ---: |
| Unset | Share stat (CREATE) | 0.275 | 3.997 | 168 |
| Unset | Open-handle stat (QUERY_INFO) | 0.268 | 3.968 | 168 |
| Unset | 128-entry directory page | 26.657 | 93.848 | 23,752 |
| Empty | Share stat (CREATE) | 0.168 | 0.522 | 168 |
| Empty | Open-handle stat (QUERY_INFO) | 0.168 | 0.526 | 168 |
| Empty | 128-entry directory page | 12.137 | 12.542 | 23,752 |

The table shows medians. Unset `TZ` adds about 3.7 µs per stat and 67 µs per page when exact offsets are available. Empty `TZ` adds about 0.35 µs per stat and 0.41 µs per page. The directory decoder captures the timezone once per page. A separate `strace` of the unset candidate showed five TZif opens across process startup and verification. No further TZif opens occurred during calibration or timed decoding, including 2,926 timed directory pages. glibc's `tzset` still checks file metadata on each zone capture with `TZ` unset, and the candidate calls `localtime_r` for each exact timestamp. [Public SMB comparison](../Smb.Client.Tests/README.md#default-linux-time-zones)

## Reproduce

Build the candidate, then give an archive of the control the same measurement harness.

Set `cpu` to one logical CPU available on the benchmark host.

~~~bash
set -euo pipefail
root=$(mktemp -d)
repo=$PWD
test_dir=tests/Smb.Client.Tests
mkdir "$root/control"
git archive b2b1f860ab4ecf71777783d0657c46ab3b8481bd | tar -x -C "$root/control"
cp "$test_dir/MetadataMeasurements.cs" "$root/control/$test_dir/"
printf 'MetadataMeasurements.Run(args[1], args.ElementAtOrDefault(2));\n' > "$root/control/$test_dir/Program.cs"
dotnet build "$root/control/$test_dir" -c Release --nologo
dotnet build "$repo/$test_dir" -c Release --nologo

for round in 1 2 3 4 5; do
    revisions=(control candidate)
    settings=(unset empty)
    if (( round % 2 == 0 )); then
        revisions=(candidate control)
        settings=(empty unset)
    fi
    for setting in "${settings[@]}"; do
        for revision in "${revisions[@]}"; do
            target="$root/control"
            expected=()
            tz=(--unsetenv TZ)
            if [[ "$setting" = empty ]]; then tz=(--setenv TZ ''); fi
            if [[ "$revision" = candidate ]]; then
                target="$repo"
                if [[ "$setting" = unset ]]; then expected=(Asia/Kolkata); else expected=(UTC); fi
            fi
            printf 'round=%s revision=%s setting=%s\n' "$round" "$revision" "$setting"
            bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /etc \
                --symlink /usr/share/zoneinfo/Asia/Kolkata /etc/localtime \
                "${tz[@]}" --unsetenv TZDIR --setenv DOTNET_TieredCompilation 0 \
                taskset -c "$cpu" dotnet "$target/$test_dir/bin/Release/net10.0/Smb.Client.Tests.dll" \
                measure-metadata exact-offset "${expected[@]}"
        done
    done
done
~~~

To verify the full managed timestamp vectors in a private system zone, replace the final command arguments with `exact-local-offsets Asia/Kolkata`. For a file-open trace, replace `taskset -c "$cpu"` with `strace -f -e trace=openat,readlink -P /etc/localtime -P /usr/share/zoneinfo/Asia/Kolkata` on a candidate run with unset `TZ`.
