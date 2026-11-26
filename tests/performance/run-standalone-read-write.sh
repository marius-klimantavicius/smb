#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )); then
    echo "Usage: $0 BASELINE_REVISION CANDIDATE_REVISION" >&2
    exit 2
fi

performance_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(git -C "$performance_dir" rev-parse --show-toplevel)
baseline=$(git -C "$repo_dir" rev-parse --verify "$1^{commit}")
candidate=$(git -C "$repo_dir" rev-parse --verify "$2^{commit}")
host_command=(dotnet)
client_command=(timeout 90s dotnet)
if [[ -n ${SMB_HOST_CPUS:-} ]]; then
    host_command=(taskset -c "$SMB_HOST_CPUS" "${host_command[@]}")
fi
if [[ -n ${SMB_CLIENT_CPUS:-} ]]; then
    client_command=(taskset -c "$SMB_CLIENT_CPUS" "${client_command[@]}")
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/smb-standalone-read-write.XXXXXXXX")
server_pid=
cleanup() {
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'baseline=%s\ncandidate=%s\nhost=%s\n' "$baseline" "$candidate" "$candidate"
date -u +%FT%TZ
uname -srmo
lscpu | sed -nE '/^(CPU\(s\)|Model name):/p'
printf 'filesystem=%s host_cpus=%s client_cpus=%s\n' \
    "$(findmnt -no FSTYPE --target "$work")" "${SMB_HOST_CPUS:-inherited}" "${SMB_CLIENT_CPUS:-inherited}"
printf 'sdk=%s\n' "$(dotnet --version)"
dotnet --list-runtimes

for variant in baseline candidate; do
    mkdir "$work/$variant"
    git -C "$repo_dir" archive "${!variant}" | tar -x -C "$work/$variant"
    driver="$work/$variant/tests/performance/StandaloneReadWrite"
    mkdir -p "$driver"
    cp "$performance_dir/StandaloneReadWrite/"{Program.cs,StandaloneReadWrite.csproj} "$driver/"
    if ! dotnet build "$driver/StandaloneReadWrite.csproj" -c Release --disable-build-servers \
        -o "$work/$variant-client" >"$work/build.log" 2>&1; then
        cat "$work/build.log" >&2
        exit 1
    fi
done
if ! dotnet build "$work/candidate/src/Smb.Host/Smb.Host.csproj" -c Release --disable-build-servers \
    -p:RestoreLockedMode=true -o "$work/host" >"$work/build.log" 2>&1; then
    cat "$work/build.log" >&2
    exit 1
fi

mkdir "$work/share"
"${host_command[@]}" "$work/host/Smb.Host.dll" ntlm-auth --addr 127.0.0.1:0 --dir "$work/share" \
    --dialect 0302 --require-signing >"$work/host.log" 2>&1 &
server_pid=$!
for (( attempt = 0; attempt < 100; attempt++ )); do
    endpoint=$(sed -nE '/SMB server listening/s/.*(127\.0\.0\.1:[0-9]+).*/\1/p' "$work/host.log")
    [[ -n $endpoint ]] && break
    kill -0 "$server_pid" 2>/dev/null || break
    sleep 0.1
done
if [[ -z $endpoint ]]; then
    cat "$work/host.log" >&2
    exit 1
fi

run_client() {
    "${client_command[@]}" "$work/$1-client/StandaloneReadWrite.dll" "${endpoint##*:}"
}

printf 'endpoint=%s dialect=0x0302 auth=NTLMv2 signing=required encryption=off client_credit_cap=default(128)\n' "$endpoint"
run_client candidate >/dev/null
run_client baseline >/dev/null
printf 'preheat=byte-verified pair with candidate first\n'
printf 'pair variant operation payload_bytes calls bytes seconds MiB/s\n'
for (( pair = 1; pair <= 10; pair++ )); do
    order=(baseline candidate)
    if (( pair % 2 == 0 )); then
        order=(candidate baseline)
    fi
    for variant in "${order[@]}"; do
        run_client "$variant" | while IFS= read -r sample; do
            printf '%s %s %s\n' "$pair" "$variant" "$sample"
        done
    done
done

if [[ -n $(find "$work/share" -mindepth 1 -print -quit) ]]; then
    echo "Fixture share was not empty after the trials." >&2
    exit 1
fi
kill "$server_pid"
wait "$server_pid"
server_pid=
if [[ -n $(ss -Hltn "src $endpoint") ]]; then
    echo "Fixture listener is still open at $endpoint." >&2
    exit 1
fi
cleanup
[[ ! -e $work ]]
printf 'cleanup=empty share, host exited, listener closed, temporary directory removed\n'
