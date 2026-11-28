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
work=$(mktemp -d -t smb-client-dns.XXXXXXXX)
network=${work##*/}
kdc=$network-kdc
client=$network-client
cleanup() {
    docker rm -f "$client" "$kdc" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

CGO_ENABLED=0 go -C "$upstream" test -mod=readonly -c -o "$work/client.test" ./client
CGO_ENABLED=0 go -C "$upstream" build -mod=readonly -o "$work/dns-zone" \
    "$PWD/tests/Kerberos.Tests/Reference/client_dns_zone.go"
python3 - "$upstream/test/testdata/test_vectors.go" "$work/client.keytab" <<'PY'
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
keytab = re.search(r'\bKEYTAB_TESTUSER1_TEST_GOKRB5\s*=\s*"([0-9a-fA-F]+)"', source)[1]
pathlib.Path(sys.argv[2]).write_bytes(bytes.fromhex(keytab))
PY
dotnet build tests/Kerberos.Tests --configuration Release --output "$work/managed"

docker network create --internal "$network" >/dev/null
docker run -d --name "$kdc" --network "$network" \
    docker.io/jcmturner/gokrb5@sha256:efffbbc8f0a4255b63df7ce38dcdaceda25944108ff617a1d8386529fefba6df >/dev/null
docker exec "$kdc" rpm -q krb5-server
kdc_address=$(docker inspect --format "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}" "$kdc")
printf 'nameserver 127.0.0.1\n' > "$work/resolv.conf"

timeout 90s docker run --rm -i --name "$client" --network "$network" \
    --mount "type=bind,source=$work,target=/fixture,readonly" \
    --mount "type=bind,source=$work/resolv.conf,target=/etc/resolv.conf,readonly" \
    --entrypoint sh mcr.microsoft.com/dotnet/sdk@sha256:240a20b94625153877c8ec4ed0394d3396f243a5663fe74b8f601c31f1dac3fc \
    -eu -s "$kdc_address" <<'SH'
ulimit -c 0
dotnet --version
cat /etc/resolv.conf
/fixture/dns-zone "$1" >> /tmp/dns.log &
resolver=$!
trap 'kill "$resolver" 2>/dev/null || true; cat /tmp/dns.log' EXIT
for attempt in 1 2 3 4 5; do
    test ! -s /tmp/dns.log || break
    kill -0 "$resolver"
    sleep 1
done
test -s /tmp/dns.log
echo "Pinned Go client"
env -u DNSUTILS_OVERRIDE_NS TESTPRIVILEGED=1 /fixture/client.test -test.v -test.timeout=30s \
    -test.run '^TestClient_Login_DNSKDCs$'
grep -q '^DNS SRV _kerberos\._udp\.test\.gokrb5\.' /tmp/dns.log
grep -q '^DNS A kdc\.test\.gokrb5\.' /tmp/dns.log
cat /tmp/dns.log
: > /tmp/dns.log
echo "Managed client"
KERBEROS_TEST_CLIENT_DNS_KEYTAB=/fixture/client.keytab dotnet /fixture/managed/Kerberos.Tests.dll \
    -method KerberosLiveTests.DiscoversKdcUsingSystemDnsAsync -failSkips
grep -q '^DNS SRV _kerberos\._udp\.test\.gokrb5\.' /tmp/dns.log
grep -q '^DNS A kdc\.test\.gokrb5\.' /tmp/dns.log
SH
