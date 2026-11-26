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
work=$(mktemp -d "${TMPDIR:-/tmp}/smb-local-read.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

printf 'baseline=%s\ncandidate=%s\n' "$baseline" "$candidate"
printf 'platform=%s sdk=%s\n' "$(uname -s -m)" "$(dotnet --version)"

build() {
    if ! dotnet build "$1" -c Release --disable-build-servers >"$work/build.log" 2>&1; then
        cat "$work/build.log" >&2
        return 1
    fi
}

for variant in baseline candidate; do
    mkdir "$work/$variant"
    git -C "$repo_dir" archive "${!variant}" | tar -x -C "$work/$variant"
    driver="$work/$variant/tests/performance/LocalBackendRead"
    mkdir -p "$driver"
    cp "$performance_dir/LocalBackendRead/"{LocalBackendRead.csproj,Program.cs} "$driver/"
    build "$driver/LocalBackendRead.csproj"
    build "$work/$variant/tests/Smb.Server.Tests/Smb.Server.Tests.csproj"
done

mkdir "$work/fixture"
run_driver() {
    DOTNET_TieredCompilation=0 dotnet \
        "$work/$1/tests/performance/LocalBackendRead/bin/Release/net10.0/LocalBackendRead.dll" "$2" "$work/fixture"
}

run_driver baseline seed
printf 'tiered_compilation=off\ntrial variant operation payload_bytes calls ns_per_call allocated_bytes_per_call\n'
for (( trial = 1; trial <= 12; trial++ )); do
    order=(baseline candidate)
    if (( trial % 2 == 0 )); then
        order=(candidate baseline)
    fi
    for variant in "${order[@]}"; do
        run_driver "$variant" measure | while IFS= read -r row; do
            printf '%s %s %s\n' "$trial" "$variant" "$row"
        done
    done
done

for variant in baseline candidate; do
    if ! env -u KERBEROS_TEST_EXPECT_PARTIAL_PAC dotnet \
        "$work/$variant/tests/Smb.Server.Tests/bin/Release/net10.0/Smb.Server.Tests.dll" >"$work/server.log" 2>&1; then
        cat "$work/server.log" >&2
        exit 1
    fi
    workflow=$(rg -Fx 'PASS Standalone NTLMv2 file and filesystem information' "$work/server.log")
    printf '%s %s\n' "$variant" "$workflow"
done
