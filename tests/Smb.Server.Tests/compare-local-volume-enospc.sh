#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
mode=${1:-}
if [[ $# -gt 1 || ( -n $mode && $mode != --file-size-limit ) ]]; then
    echo "Usage: $0 [--file-size-limit]" >&2
    exit 2
fi
if [[ $(uname -s) != Linux ]]; then
    echo 'This fixture requires Linux.' >&2
    exit 1
fi

stage=$(mktemp -d)
host_pid=
log_pid=
cleanup() {
    if [[ -n $host_pid ]]; then
        kill "$host_pid" 2>/dev/null || true
        wait "$host_pid" 2>/dev/null || true
    fi
    if [[ -n $log_pid ]]; then
        wait "$log_pid" 2>/dev/null || true
    fi
    rm -rf -- "$stage"
}
trap cleanup EXIT

if [[ $mode != --file-size-limit ]] && { [[ $(getconf PAGESIZE) != 4096 ]] ||
    ! unshare --user --map-root-user --mount --propagation private true; }; then
    echo 'This fixture requires Linux with 4 KiB pages and a private user and mount namespace.' >&2
    exit 1
fi

module=github.com/sonroyaalmerol/go-smb-server
version=v0.2.1-0.20260715123731-d07dc723a292
digest=fd3844ffb7b65c92490017a23fb6aa6cafe4f1fd3e83e22ce5c2ab6af208bbf0
export GOTOOLCHAIN=go1.26.0
cd "$stage"
archive=$(go mod download -json "$module@$version" | python3 -c 'import json, sys; print(json.load(sys.stdin)["Zip"])')
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check
unzip -q "$archive"
cd "$stage/$module@$version"
cp "$repo/tests/Smb.Server.Tests/Reference/"{directory_pages_test.go,local_volume_enospc_linux_test.go} smb/server/
go test -c -o "$stage/server.test" ./smb/server

dotnet build "$repo/tests/Smb.Server.Tests/Smb.Server.Tests.csproj" -c Release --nologo --artifacts-path "$stage/managed"

if [[ $mode == --file-size-limit ]]; then
    limit=1024
    retry_limit=1026
    test_args=(-test.v -test.timeout=20s '-test.run=^TestPortLocalFileSizeLimitWire$')
    mkdir "$stage/go-share" "$stage/managed-share"
    touch "$stage/go-share/data" "$stage/managed-share/data"

    echo 'Pinned Go SMB WRITE with a 1,024-byte process file-size limit'
    (
        export SMB_FILE_SIZE_LIMIT_ROOT="$stage/go-share" SMB_FIXTURE_ENDPOINT=
        trap '' XFSZ
        exec prlimit --fsize="$limit:$retry_limit" -- "$stage/server.test" "${test_args[@]}"
    ) | cat

    echo 'Managed SMB WRITE with a 1,024-byte process file-size limit'
    # Drain through a pipe so logging is independent of the server's file-size limit.
    mkfifo "$stage/host.output"
    touch "$stage/host.log"
    cat <"$stage/host.output" >"$stage/host.log" &
    log_pid=$!
    (
        trap '' XFSZ
        exec dotnet "$stage/managed/bin/Smb.Server.Tests/release/Smb.Server.Tests.dll" --serve-go-fixture "$stage/managed-share"
    ) >"$stage/host.output" 2>&1 &
    host_pid=$!
    for ((attempt=0; attempt<100; attempt++)); do
        endpoint=$(sed -n 's/^SMB server listening on //p' "$stage/host.log")
        if [[ -n $endpoint ]] || ! kill -0 "$host_pid" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if [[ -z $endpoint ]]; then
        cat "$stage/host.log" >&2
        exit 1
    fi
    # CoreCLR initializes before the limit applies to the SMB operations.
    prlimit --pid "$host_pid" --fsize="$limit:$retry_limit"
    SMB_FILE_SIZE_LIMIT_ROOT="$stage/managed-share" SMB_FILE_SIZE_LIMIT_PID="$host_pid" \
        SMB_FIXTURE_ENDPOINT="$endpoint" "$stage/server.test" "${test_args[@]}"
    exit
fi

dotnet build "$repo/tests/Smb.Server.Vfs.Tests/Smb.Server.Vfs.Tests.csproj" -c Release --nologo --artifacts-path "$stage/managed"

unshare --user --map-root-user --mount --propagation private bash -s -- "$stage" <<'PRIVATE_MOUNT'
set -euo pipefail
stage=$1
scratch="$stage/volume"
host_pid=
mkdir "$scratch"
cleanup() {
    if [[ -n $host_pid ]]; then
        kill "$host_pid" 2>/dev/null || true
        wait "$host_pid" 2>/dev/null || true
    fi
    if mountpoint -q "$scratch"; then
        umount "$scratch"
    fi
}
trap cleanup EXIT

prepare_volume() {
    mount -t tmpfs -o size=1M,nr_inodes=64,nodev,nosuid,noexec tmpfs "$scratch"
    if [[ $(findmnt -n -o FSTYPE --mountpoint "$scratch") != tmpfs ||
          $(stat -f -c '%S %b %a' "$scratch") != '4096 256 256' ]]; then
        echo 'Expected a fresh 1 MiB tmpfs before allocating filler.' >&2
        exit 1
    fi
    dd if=/dev/zero of="$scratch/filler" bs=4096 count=254 status=none
    touch "$scratch/data"
    if [[ $(stat -f -c '%a' "$scratch") != 2 ]]; then
        echo 'Expected exactly two free pages before writing the seed.' >&2
        exit 1
    fi
    echo "$1 on fresh 1 MiB tmpfs (two free pages before seed)"
}

export SMB_ENOSPC_ROOT="$scratch" SMB_FIXTURE_ENDPOINT=
test_bin="$stage/server.test"
managed="$stage/managed/bin"

prepare_volume 'Pinned Go direct VFS'
"$test_bin" -test.v -test.timeout=20s -test.run='^TestPortLocalVolumeEnospcDirect$'
umount "$scratch"

prepare_volume 'Managed direct VFS'
dotnet "$managed/Smb.Server.Vfs.Tests/release/Smb.Server.Vfs.Tests.dll" --check-local-volume-enospc "$scratch"
umount "$scratch"

prepare_volume 'Pinned Go SMB WRITE'
"$test_bin" -test.v -test.timeout=20s -test.run='^TestPortLocalVolumeEnospcWire$'
umount "$scratch"

prepare_volume 'Managed SMB WRITE'
dotnet "$managed/Smb.Server.Tests/release/Smb.Server.Tests.dll" --serve-go-fixture "$scratch" >"$stage/host.log" 2>&1 &
host_pid=$!
for ((attempt=0; attempt<100; attempt++)); do
    SMB_FIXTURE_ENDPOINT=$(sed -n 's/^SMB server listening on //p' "$stage/host.log")
    if [[ -n $SMB_FIXTURE_ENDPOINT ]] || ! kill -0 "$host_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if [[ -z $SMB_FIXTURE_ENDPOINT ]]; then
    cat "$stage/host.log" >&2
    exit 1
fi
"$test_bin" -test.v -test.timeout=20s -test.run='^TestPortLocalVolumeEnospcWire$'
PRIVATE_MOUNT
