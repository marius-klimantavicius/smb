#!/usr/bin/env bash
set -euo pipefail

mode=ntlm-auth
client_options=()
if [[ ${1:-} == --encrypted ]]; then
    mode=encrypted
    client_options=(-encrypt)
    shift
fi
if (( $# < 2 || $# > 3 )); then
    echo "Usage: $0 [--encrypted] GO_SERVER_CHECKOUT GO_CLIENT_CHECKOUT [MANAGED_REVISION]" >&2
    exit 2
fi

performance_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(git -C "$performance_dir" rev-parse --show-toplevel)
managed_revision=$(git -C "$repo_dir" rev-parse --verify "${3:-HEAD}^{commit}")
server_revision=d07dc723a2926177b4bc20c806d95cb2c3b1c70a
client_revision=82da9adcf15307deb147fbe4a0732d0e0b657e2c
work=$(mktemp -d "${TMPDIR:-/tmp}/smb-read-write.XXXXXXXX")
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

mkdir "$work/go-server" "$work/go-client" "$work/managed"
git -C "$1" archive "$server_revision" | tar -x -C "$work/go-server"
git -C "$2" archive "$client_revision" | tar -x -C "$work/go-client"
git -C "$repo_dir" archive "$managed_revision" | tar -x -C "$work/managed"

printf 'go_server_revision=%s go_client_revision=%s managed_revision=%s\n' \
    "$server_revision" "$client_revision" "$managed_revision"
if [[ $mode == encrypted ]]; then
    printf 'mode=required-encryption dialect=0x0302 fixture=loopback-localdisk auth=NTLMv2\n'
fi
date -u +%FT%TZ
uname -srmo
lscpu | sed -nE '/^(CPU\(s\)|Model name):/p'
findmnt --noheadings --output FSTYPE --target "$work"
GOTOOLCHAIN=go1.26.0 go version
GOTOOLCHAIN=go1.22.2 go version
dotnet --version
dotnet --list-runtimes
(
    cd "$work/go-server"
    GOTOOLCHAIN=go1.26.0 go build -mod=readonly -trimpath -o "$work/server" "./examples/$mode"
    if [[ $mode == encrypted ]]; then
        GOTOOLCHAIN=go1.26.0 go build -mod=readonly -trimpath -o "$work/server-311" \
            "$performance_dir/Reference/encrypted_server_311.go"
    fi
)
(
    cd "$work/go-client"
    GOTOOLCHAIN=go1.22.2 go build -mod=readonly -trimpath -o "$work/client" "$performance_dir"/GoReadWrite/*.go
)
dotnet build "$work/managed/src/Smb.Host/Smb.Host.csproj" -c Release -p:RestoreLockedMode=true -o "$work/host"

run_case() {
    local server=$1 trial=$2 endpoint=$3 operation=$4 size=$5 warmup=$6 count=$7 measurement
    local -a args=("${client_options[@]}" -addr "$endpoint" -clients 4 -operation "$operation" -size "$size")
    "$work/client" "${args[@]}" -count "$warmup" >/dev/null
    measurement=$("$work/client" "${args[@]}" -count "$count")
    printf 'server=%s trial=%s %s\n' "$server" "$trial" "$measurement"
}

start_server() {
    local server=$1 share=$2 dialect=$3 attempt log="$work/server.log"
    local -a command=("$work/server")
    if [[ $server == managed ]]; then
        command=(dotnet "$work/host/Smb.Host.dll" "$mode" --dialect "$dialect")
    elif [[ $dialect == 0311 ]]; then
        command=("$work/server-311")
    fi
    mkdir "$share"
    "${command[@]}" --addr 127.0.0.1:0 --dir "$share" >"$log" 2>&1 &
    server_pid=$!
    endpoint=
    for (( attempt = 0; attempt < 100; attempt++ )); do
        endpoint=$(sed -nE '/[Ss][Mm][Bb] server listening/s/.*(127\.0\.0\.1:[0-9]+).*/\1/p' "$log")
        if [[ -n $endpoint ]] || ! kill -0 "$server_pid" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if [[ -z $endpoint ]]; then
        cat "$log" >&2
        echo "$server failed to start" >&2
        return 1
    fi
}

stop_server() {
    kill "$server_pid"
    wait "$server_pid"
    server_pid=
    rmdir "$1"
}

run_probe() {
    local server=$1 label=$2 size=$3 line status=0
    shift 3
    "$work/client" "${client_options[@]}" -addr "$endpoint" -size "$size" -probe "$@" >"$work/probe.log" 2>&1 || status=$?
    while IFS= read -r line; do
        printf 'server=%s %s %s\n' "$server" "$label" "$line"
    done <"$work/probe.log"
    return "$status"
}

run_server() {
    local server=$1 trial=$2 endpoint size
    local share="$work/share-$server-$trial"
    start_server "$server" "$share" 0302
    for size in 4096 1048576; do
        run_probe "$server" "trial=$trial" "$size"
    done
    run_case "$server" "$trial" "$endpoint" read 4096 512 4096
    run_case "$server" "$trial" "$endpoint" write 4096 512 4096
    run_case "$server" "$trial" "$endpoint" read 1048576 16 128
    run_case "$server" "$trial" "$endpoint" write 1048576 16 128

    stop_server "$share"
}

run_dialect_probe() {
    local server=$1 endpoint status=0 share="$work/share-$1-311"
    start_server "$server" "$share" 0311
    run_probe "$server" "dialect_probe=0x0311" 4096 -dialect 0x0311 || status=$?
    printf 'server=%s dialect_probe=0x0311 exit=%d\n' "$server" "$status"
    stop_server "$share"
}

if [[ $mode == encrypted ]]; then
    run_dialect_probe go
    run_dialect_probe managed
fi
for trial in 1 2 3 4 5; do
    if (( trial % 2 == 1 )); then
        run_server go "$trial"
        run_server managed "$trial"
    else
        run_server managed "$trial"
        run_server go "$trial"
    fi
done
