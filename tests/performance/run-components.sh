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
tiered_compilation=${DOTNET_TieredCompilation:-0}
work=$(mktemp -d "${TMPDIR:-/tmp}/smb-components.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

managed_harness="$work/managed/tests/performance/Components"
mkdir -p "$work/go" "$managed_harness"
git -C "$1" archive "$server_revision" | tar -x -C "$work/go"
git -C "$repo_dir" archive "$managed_revision" src/Smb.Cryptography src/Smb.Wire notices | tar -x -C "$work/managed"
cp -- "$performance_dir/Components/Components.csproj" "$performance_dir/Components/Program.cs" "$managed_harness"

printf 'go_server_revision=%s managed_revision=%s\n' "$server_revision" "$managed_revision"
date -u +%FT%TZ
uname -srmo
lscpu | sed -nE '/^(CPU\(s\)|Model name):/p'
sed -n '/^Cpus_allowed_list:/p' /proc/self/status
GOTOOLCHAIN=go1.26.0 go version
dotnet --version
printf 'DOTNET_TieredCompilation=%s\n' "$tiered_compilation"
dotnet build "$managed_harness/Components.csproj" -c Release -p:RestoreLockedMode=true -o "$work/managed-bin" --nologo >&2

packages=(encryption signing wire)
benches='^Benchmark(Seal|Open|DeriveKey|Sign|Verify|DeriveSigningKey|HeaderEncode|HeaderParse|ReadResponseAlloc|UTF16FromBytes|UTF16ToBytes)$'
(
    cd "$work/go"
    for package in "${packages[@]}"; do
        GOTOOLCHAIN=go1.26.0 go test -mod=readonly -c -o "$work/$package.test" "./smb/$package"
    done
)

run_go() {
    printf '\nGo trial %s\n' "$1"
    for package in "${packages[@]}"; do
        "$work/$package.test" -test.run '^$' -test.bench "$benches" -test.benchmem -test.benchtime=300ms -test.cpu=1 |
            sed 's/[[:blank:]]*$//'
    done
}

run_managed() {
    printf '\nManaged trial %s\n' "$1"
    DOTNET_TieredCompilation="$tiered_compilation" dotnet "$work/managed-bin/Components.dll"
}

for trial in 1 2 3 4 5; do
    if (( trial % 2 == 1 )); then
        run_go "$trial"
        run_managed "$trial"
    else
        run_managed "$trial"
        run_go "$trial"
    fi
done
