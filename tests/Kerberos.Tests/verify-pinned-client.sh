#!/usr/bin/env bash
set -euo pipefail
umask 077
ulimit -c 0

if (( $# != 1 )); then
    echo "usage: $0 /path/to/pinned/gokrb5/v8" >&2
    exit 2
fi

upstream=$(realpath "$1")
cd "$(dirname "$0")/../.."
work=$(mktemp -d -t smb-client-interop.XXXXXXXX)
network=${work##*/}
containers=()
cleanup() {
    if (( ${#containers[@]} )); then
        docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
    fi
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

python3 - "$upstream/test/testdata/test_vectors.go" "$work" <<'PY'
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
directory = pathlib.Path(sys.argv[2])
for name, fixture in (
    ("testuser1", "KEYTAB_TESTUSER1_TEST_GOKRB5"),
    ("testuser2", "KEYTAB_TESTUSER2_TEST_GOKRB5"),
    ("wrong-password", "KEYTAB_TESTUSER1_TEST_GOKRB5_WRONGPASSWD"),
    ("service", "HTTP_KEYTAB"),
    ("resource", "KEYTAB_SYSHTTP_RESDOM_GOKRB5"),
):
    value = re.search(r'\b' + fixture + r'\s*=\s*"([0-9a-fA-F]+)"', source)[1]
    (directory / (name + ".keytab")).write_bytes(bytes.fromhex(value))
PY

docker network create "$network" >/dev/null
start_fixture() {
    local role=$1 digest=$2
    shift 2
    fixture="$network-$role"
    containers+=("$fixture")
    docker run -d --name "$fixture" --network "$network" "$@" \
        "docker.io/jcmturner/gokrb5@sha256:$digest" >/dev/null
    printf '%s %s\n' "$role" "$digest"
}
publish_endpoint() {
    local endpoint
    endpoint=$(docker port "$fixture" "$2")
    export "KERBEROS_TEST_CLIENT_$1=${3-}$endpoint"
}

start_fixture default efffbbc8f0a4255b63df7ce38dcdaceda25944108ff617a1d8386529fefba6df \
    -p 127.0.0.1::88/tcp -p 127.0.0.1::88/udp \
    --mount "type=bind,source=$work,target=/fixture"
default_fixture=$fixture
publish_endpoint DEFAULT_TCP 88/tcp
publish_endpoint DEFAULT_UDP 88/udp
start_fixture older 470174918c627caa279c2e2b3baadaf1a7c9ba4ec61e71c74d60b2136b72cc45 \
    -p 127.0.0.1::88/udp
publish_endpoint OLDER_UDP 88/udp
older_fixture=$fixture
start_fixture latest 0df1171d24e0bf4ac6add6ca6f4a604f69e5d8c0891f01e158d7ad870cde95a7 \
    -p 127.0.0.1::88/tcp -p 127.0.0.1::88/udp
publish_endpoint LATEST_TCP 88/tcp
publish_endpoint LATEST_UDP 88/udp
latest_fixture=$fixture
start_fixture short caafd05390d6e52ba1ef88580b124f3073e6d332037d75dcd67ffd7f4d5b817e \
    -p 127.0.0.1::88/tcp
publish_endpoint SHORT_TCP 88/tcp
start_fixture resource 31bd0837cf3a77ab1d3ede7548d6cd168a5afbee7a6a01f970cd4a841d42cefa \
    -p 127.0.0.1::88/tcp
publish_endpoint RESOURCE_TCP 88/tcp
start_fixture password efffbbc8f0a4255b63df7ce38dcdaceda25944108ff617a1d8386529fefba6df \
    -p 127.0.0.1::88/tcp -p 127.0.0.1::464/tcp
publish_endpoint PASSWORD_KDC_TCP 88/tcp
publish_endpoint PASSWORD_TCP 464/tcp
start_fixture http 372dfb026206560ac7be571e2b1b176eb2acc7996267024a22a7977a089d0a4e \
    -p 127.0.0.1::80/tcp
publish_endpoint HTTP 80/tcp http://
export KERBEROS_TEST_CLIENT_FIXTURES=$work

docker exec "$default_fixture" rpm -q krb5-server
for fixture in "$older_fixture" "$latest_fixture"; do
    docker exec "$fixture" krb5-config --version
done

cat > "$work/native.conf" <<'EOF'
[libdefaults]
    default_realm = TEST.GOKRB5
    dns_lookup_kdc = false
    forwardable = true
    noaddresses = true
    udp_preference_limit = 1
    default_tkt_enctypes = aes256-cts-hmac-sha1-96
    default_tgs_enctypes = aes256-cts-hmac-sha1-96
[realms]
    TEST.GOKRB5 = {
        kdc = 127.0.0.1:88
    }
EOF

native() {
    docker exec -i --user "$(id -u):$(id -g)" -e KRB5_CONFIG=/fixture/native.conf \
        -e "KRB5CCNAME=FILE:/fixture/$1.ccache" "$default_fixture" "${@:2}"
}

for attempt in {1..20}; do
    if printf '%s\n' passwordvalue | native tgt kinit testuser1@TEST.GOKRB5; then
        break
    fi
    (( attempt < 20 )) || exit 1
    sleep 0.5
done
cp "$work/tgt.ccache" "$work/service.ccache"
native service kvno HTTP/host.test.gokrb5
export KERBEROS_TEST_EXCHANGE_METADATA="$work/exchange-metadata.json"
go -C "$upstream" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/kdc_exchange_metadata_oracle.go" \
    "$KERBEROS_TEST_CLIENT_LATEST_TCP" > "$KERBEROS_TEST_EXCHANGE_METADATA"
go -C "$upstream" run -mod=readonly "$PWD/tests/Kerberos.Tests/Reference/client_service_renewal_oracle.go" \
    "$KERBEROS_TEST_CLIENT_LATEST_TCP"
dotnet run --project tests/Kerberos.Tests --configuration Release
