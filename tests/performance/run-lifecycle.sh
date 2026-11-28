#!/usr/bin/env bash
set -euo pipefail

if (( $# < 1 || $# > 2 )); then
    echo "Usage: $0 GO_SERVER_CHECKOUT [MANAGED_REVISION]" >&2
    exit 2
fi

performance_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(git -C "$performance_dir" rev-parse --show-toplevel)
managed_revision=$(git -C "$repo_dir" rev-parse --verify "${2:-HEAD}^{commit}")
server_revision=d07dc723a2926177b4bc20c806d95cb2c3b1c70a
work=$(mktemp -d "${TMPDIR:-/tmp}/smb-lifecycle.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

managed_harness="$work/managed/tests/performance/LifecycleHost"
mkdir -p "$work/go" "$managed_harness"
git -C "$1" archive "$server_revision" | tar -x -C "$work/go"
license_path=LICENSE
if ! git -C "$repo_dir" cat-file -e "$managed_revision:LICENSE" 2>/dev/null; then
    license_path=notices
fi
git -C "$repo_dir" archive "$managed_revision" src "$license_path" | tar -x -C "$work/managed"
cp -- "$performance_dir/LifecycleHost/"{LifecycleHost.csproj,Program.cs} "$managed_harness"
cp -- "$performance_dir/Reference/lifecycle_test.go" "$work/go/smb/server"

printf 'go_server_revision=%s managed_revision=%s\n' "$server_revision" "$managed_revision"
date -u +%FT%TZ
uname -srmo
lscpu | sed -nE '/^(CPU\(s\)|Model name):/p'
sed -n '/^Cpus_allowed_list:/p' /proc/self/status
printf 'share_fs=%s\n' "$(findmnt -n -o FSTYPE -T "$work")"
GOTOOLCHAIN=go1.26.0 go version
dotnet --version
dotnet --list-runtimes | sed -n '/^Microsoft.NETCore.App 10\./p'
dotnet build "$managed_harness/LifecycleHost.csproj" -c Release -p:RestoreLockedMode=true -o "$work/managed-bin" --nologo >&2
(
    cd "$work/go"
    GOTOOLCHAIN=go1.26.0 go test -mod=readonly -c -o "$work/lifecycle.test" ./smb/server
)

TMPDIR="$work" SMB_LIFECYCLE_MANAGED_HOST="$work/managed-bin/LifecycleHost.dll" \
    "$work/lifecycle.test" -test.run '^TestPortLifecycleComparison$' -test.v -test.timeout=2m
