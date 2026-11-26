#!/usr/bin/env bash
set -euo pipefail

mode=ntlm-auth
client_options=()
signing_policy=
candidate_revision=
if [[ ${1:-} == --encrypted ]]; then
    mode=encrypted
    client_options=(-encrypt)
    shift
elif [[ ${1:-} == --signing-required ]]; then
    signing_policy=signing-required
    client_options=(-sign)
    shift
elif [[ ${1:-} == --signed ]]; then
    signing_policy=signing-enabled
    shift
fi
if (( $# < 2 || $# > 4 )) ||
    { [[ -n $signing_policy ]] && (( $# != 4 )); } ||
    { [[ -z $signing_policy && $mode != encrypted ]] && (( $# == 4 )); }; then
    echo "Usage: $0 GO_SERVER_CHECKOUT GO_CLIENT_CHECKOUT [MANAGED_REVISION]" >&2
    echo "       $0 --encrypted GO_SERVER_CHECKOUT GO_CLIENT_CHECKOUT [MANAGED_REVISION [CANDIDATE_REVISION]]" >&2
    echo "       $0 (--signed|--signing-required) GO_SERVER_CHECKOUT GO_CLIENT_CHECKOUT BASELINE_REVISION CANDIDATE_REVISION" >&2
    exit 2
fi

performance_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(git -C "$performance_dir" rev-parse --show-toplevel)
managed_revision=$(git -C "$repo_dir" rev-parse --verify "${3:-HEAD}^{commit}")
if (( $# == 4 )); then
    candidate_revision=$(git -C "$repo_dir" rev-parse --verify "$4^{commit}")
fi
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
if [[ -n $candidate_revision ]]; then
    mkdir "$work/candidate"
    git -C "$repo_dir" archive "$candidate_revision" | tar -x -C "$work/candidate"
fi

printf 'go_server_revision=%s go_client_revision=%s managed_revision=%s\n' \
    "$server_revision" "$client_revision" "$managed_revision"
if [[ $mode == encrypted ]]; then
    printf 'mode=required-encryption dialect=0x0302 fixture=loopback-localdisk auth=NTLMv2\n'
    if [[ -n $candidate_revision ]]; then
        printf 'candidate_revision=%s clock_ticks_per_second=%s\n' "$candidate_revision" "$(getconf CLK_TCK)"
    fi
elif [[ -n $signing_policy ]]; then
    printf 'mode=%s dialect=0x0302 fixture=loopback-localdisk auth=NTLMv2 candidate_revision=%s clock_ticks_per_second=%s\n' \
        "$signing_policy" "$candidate_revision" "$(getconf CLK_TCK)"
fi
date -u +%FT%TZ
uname -srmo
lscpu | sed -nE '/^(CPU\(s\)|Model name):/p'
sed -n '/^Cpus_allowed_list:/p' /proc/self/status
findmnt --noheadings --output FSTYPE --target "$work"
GOTOOLCHAIN=go1.26.0 go version
GOTOOLCHAIN=go1.22.2 go version
dotnet --version
dotnet --list-runtimes
(
    cd "$work/go-server"
    GOTOOLCHAIN=go1.26.0 go build -mod=readonly -trimpath -o "$work/server" "./examples/$mode"
    if [[ $mode == encrypted && -z $candidate_revision ]]; then
        GOTOOLCHAIN=go1.26.0 go build -mod=readonly -trimpath -o "$work/server-311" \
            "$performance_dir/Reference/encrypted_server_311.go"
    fi
)
(
    cd "$work/go-client"
    GOTOOLCHAIN=go1.22.2 go build -mod=readonly -trimpath -o "$work/client" "$performance_dir"/GoReadWrite/*.go
)
dotnet build "$work/managed/src/Smb.Host/Smb.Host.csproj" -c Release -p:RestoreLockedMode=true -o "$work/host"
if [[ -n $candidate_revision ]]; then
    dotnet build "$work/candidate/src/Smb.Host/Smb.Host.csproj" -c Release -p:RestoreLockedMode=true -o "$work/candidate-host"
fi

run_case() {
    local server=$1 trial=$2 endpoint=$3 operation=$4 size=$5 warmup=$6 count=$7 measurement
    local -a args=("${client_options[@]}" -addr "$endpoint" -clients 4 -operation "$operation" -size "$size")
    "$work/client" "${args[@]}" -count "$warmup" >/dev/null
    if [[ -n $candidate_revision ]]; then
        local before after
        before=$(server_cpu_ticks)
        measurement=$("$work/client" "${args[@]}" -count "$count")
        after=$(server_cpu_ticks)
        printf 'server=%s trial=%s %s host_cpu_ticks=%d\n' "$server" "$trial" "$measurement" "$((after - before))"
    else
        measurement=$("$work/client" "${args[@]}" -count "$count")
        printf 'server=%s trial=%s %s\n' "$server" "$trial" "$measurement"
    fi
}

server_cpu_ticks() {
    local stat
    local -a fields
    read -r stat < "/proc/$server_pid/stat"
    read -r -a fields <<< "${stat##*) }"
    printf '%d\n' "$((fields[11] + fields[12]))"
}

start_server() {
    local server=$1 share=$2 dialect=$3 attempt log="$work/server.log"
    local -a command=("$work/server")
    if [[ $server == candidate ]]; then
        command=(dotnet "$work/candidate-host/Smb.Host.dll" "$mode" --dialect "$dialect")
    elif [[ $server == managed ]]; then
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

run_signing_trial() {
    local group=$1 trial=$2 server size endpoint
    shift 2
    printf '\ngroup=%s trial=%s order=%s\n' "$group" "$trial" "$*"
    for server in "$@"; do
        local share="$work/share-$server"
        start_server "$server" "$share" 0302
        for size in 4096 1048576; do
            if ! run_probe "$server" "group=$group trial=$trial" "$size"; then
                cat "$work/server.log" >&2
                return 1
            fi
        done
        case "$group" in
            small | repeat)
                run_case "$server" "$trial" "$endpoint" mixed 4096 512 4096
                ;;
            controls)
                run_case "$server" "$trial" "$endpoint" read 4096 512 4096
                run_case "$server" "$trial" "$endpoint" write 4096 512 4096
                run_case "$server" "$trial" "$endpoint" mixed 65536 64 512
                run_case "$server" "$trial" "$endpoint" mixed 1048576 8 35
                run_case "$server" "$trial" "$endpoint" read 1048576 16 128
                run_case "$server" "$trial" "$endpoint" write 1048576 16 128
                ;;
            large-mixed)
                run_case "$server" "$trial" "$endpoint" mixed 1048576 8 35
                ;;
            large-read)
                run_case "$server" "$trial" "$endpoint" read 1048576 16 128
                ;;
            large-write)
                run_case "$server" "$trial" "$endpoint" write 1048576 16 128
                ;;
        esac
        stop_server "$share"
    done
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

if [[ -n $signing_policy ]]; then
    orders=('go managed candidate' 'go candidate managed' 'managed go candidate' 'managed candidate go'
        'candidate go managed' 'candidate managed go')
    read -r -a groups <<< "${SMB_SIGNING_GROUPS:-small repeat controls}"
    for group in "${groups[@]}"; do
        case "$group" in
            small | repeat | controls | large-mixed | large-read | large-write) ;;
            *) echo "Unknown signing workload group '$group'." >&2; exit 2 ;;
        esac
        for (( trial = 1; trial <= ${#orders[@]}; trial++ )); do
            index=$((trial - 1))
            if [[ $group == repeat ]]; then
                index=$((${#orders[@]} - trial))
            fi
            read -r -a order <<< "${orders[index]}"
            run_signing_trial "$group" "$trial" "${order[@]}"
        done
    done
    exit
fi

if [[ $mode == encrypted ]]; then
    if [[ -n $candidate_revision ]]; then
        orders=('go managed candidate' 'candidate managed go' 'managed candidate go'
            'go candidate managed' 'candidate go managed' 'managed go candidate')
        for window in 1 2; do
            printf '\nwindow=%s start=%s loadavg="%s"\n' "$window" "$(date -u +%FT%TZ)" "$(cat /proc/loadavg)"
            for index in "${!orders[@]}"; do
                trial=$(( (window - 1) * ${#orders[@]} + index + 1 ))
                order_index=$index
                if (( window == 2 )); then
                    order_index=$(( ${#orders[@]} - 1 - index ))
                fi
                read -r -a order <<< "${orders[order_index]}"
                printf 'window=%s trial=%s order=%s\n' "$window" "$trial" "${order[*]}"
                for server in "${order[@]}"; do
                    run_server "$server" "$trial"
                done
            done
            printf 'window=%s end=%s loadavg="%s"\n' "$window" "$(date -u +%FT%TZ)" "$(cat /proc/loadavg)"
        done
        exit
    fi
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
