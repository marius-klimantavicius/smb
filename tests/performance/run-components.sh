#!/usr/bin/env bash
set -euo pipefail

signing_only=false
if [[ ${1:-} == --signing ]]; then
    signing_only=true
    shift
fi
if { $signing_only && (( $# != 3 )); } || { ! $signing_only && (( $# < 1 || $# > 2 )); }; then
    echo "Usage: $0 GO_SERVER_CHECKOUT [MANAGED_REVISION]" >&2
    echo "       $0 --signing GO_SERVER_CHECKOUT BASELINE_REVISION CANDIDATE_REVISION" >&2
    exit 2
fi

performance_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(git -C "$performance_dir" rev-parse --show-toplevel)
managed_revision=$(git -C "$repo_dir" rev-parse --verify "${2:-HEAD}^{commit}")
if $signing_only; then
    candidate_revision=$(git -C "$repo_dir" rev-parse --verify "$3^{commit}")
fi
server_revision=d07dc723a2926177b4bc20c806d95cb2c3b1c70a
tiered_compilation=${DOTNET_TieredCompilation:-0}
work=$(mktemp -d "${TMPDIR:-/tmp}/smb-components.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

mkdir "$work/go"
git -C "$1" archive "$server_revision" | tar -x -C "$work/go"

build_managed() {
    local variant=$1 revision=$2 harness="$work/$1/tests/performance/Components"
    mkdir -p "$harness"
    local license_path=LICENSE
    if ! git -C "$repo_dir" cat-file -e "$revision:LICENSE" 2>/dev/null; then
        license_path=notices
    fi
    git -C "$repo_dir" archive "$revision" src "$license_path" | tar -x -C "$work/$variant"
    cp -- "$performance_dir/Components/Components.csproj" "$performance_dir/Components/Program.cs" "$harness"
    dotnet build "$harness/Components.csproj" -c Release -p:RestoreLockedMode=true -o "$work/$variant-bin" --nologo >&2
}

printf 'go_server_revision=%s managed_revision=%s\n' "$server_revision" "$managed_revision"
date -u +%FT%TZ
uname -srmo
lscpu | sed -nE '/^(CPU\(s\)|Model name):/p'
sed -n '/^Cpus_allowed_list:/p' /proc/self/status
GOTOOLCHAIN=go1.26.0 go version
dotnet --version
printf 'DOTNET_TieredCompilation=%s\n' "$tiered_compilation"
build_managed managed "$managed_revision"

packages=(encryption signing wire)
benches='^Benchmark(Seal|Open|DeriveKey|Sign|Verify|DeriveSigningKey|HeaderEncode|HeaderParse|ReadResponseAlloc|UTF16FromBytes|UTF16ToBytes)$'
managed_options=()
if $signing_only; then
    printf 'candidate_revision=%s\n' "$candidate_revision"
    build_managed candidate "$candidate_revision"
    cp -- "$performance_dir/Reference/signing_sizes_test.go" "$work/go/smb/signing/"
    packages=(signing)
    benches='^BenchmarkSigningSizes$'
    managed_options=(--signing 80 113 256 4176 4208 65648 1048688)
fi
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
    local variant=$1 trial=$2
    printf '\n%s trial %s\n' "${variant^}" "$trial"
    DOTNET_TieredCompilation="$tiered_compilation" dotnet "$work/$variant-bin/Components.dll" "${managed_options[@]}"
}

if $signing_only; then
    orders=('Go managed candidate' 'Go candidate managed' 'managed Go candidate' 'managed candidate Go'
        'candidate Go managed' 'candidate managed Go')
    for (( index = 0; index < ${#orders[@]}; index++ )); do
        read -r -a order <<< "${orders[index]}"
        for variant in "${order[@]}"; do
            if [[ $variant == Go ]]; then
                run_go "$((index + 1))"
            else
                run_managed "$variant" "$((index + 1))"
            fi
        done
    done
    exit
fi

for trial in 1 2 3 4 5; do
    if (( trial % 2 == 1 )); then
        run_go "$trial"
        run_managed managed "$trial"
    else
        run_managed managed "$trial"
        run_go "$trial"
    fi
done
