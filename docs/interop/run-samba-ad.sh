#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
ulimit -c 0

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
revision=$(git -C "$repo" rev-parse --verify "${1:-30be1c6}^{commit}")
image=${SAMBA_AD_IMAGE:-sha256:a54b901bd8f56f1afdd3d845e9cef3df08d743fd541d92478a0b8f083878797c}
work=$(mktemp -d /tmp/smb-ad-interop.XXXXXXXX)
container=
network=
cleanup() {
    local status=$?
    rm -rf -- "$work" || status=1
    if [[ -n $container ]]; then docker rm -f "$container" >/dev/null || status=1; fi
    if [[ -n $network ]]; then docker network rm "$network" >/dev/null || status=1; fi
    exit "$status"
}
trap cleanup EXIT

mkdir "$work/source" "$work/credentials"
git -C "$repo" archive "$revision" | tar -x -C "$work/source"
printf 'Managed revision %s, SDK %s\n' "$revision" "$(dotnet --version)"
network=$(docker network create "${work##*/}")
container=$(docker run --pull=never -d --network "$network" --hostname dc.adphase2.test \
    --publish 127.0.0.1::88/tcp --tmpfs /fixture:mode=0700 --entrypoint /bin/sh "$image" -c 'exec sleep infinity')

docker exec "$container" sh -eu -c '
    umask 077
    export DEBIAN_FRONTEND=noninteractive
    apt-get update >/fixture/packages.log 2>&1
    apt-get install -y --no-install-recommends samba-ad-dc samba-ad-provision krb5-user >>/fixture/packages.log 2>&1
    dpkg-query -W samba krb5-user
' || { echo 'Could not install the fixture packages inside the container.' >&2; exit 1; }

docker exec "$container" sh -eu -c '
    umask 077
    samba-tool domain provision --realm=ADPHASE2.TEST --domain=ADPHASE2 --host-name=dc \
        --server-role=dc --dns-backend=SAMBA_INTERNAL --targetdir=/fixture/ad \
        --option="posix:eadb = /fixture/eadb.tdb" >/fixture/provision.log 2>&1
    conf=/fixture/ad/etc/smb.conf
    tool() { samba-tool "$@" --configfile="$conf" >>/fixture/provision.log 2>&1; }
    python3 -c "import secrets; print(secrets.token_urlsafe(32) + \"Aa9!\")" >/fixture/client.password
    tool user create phase2user "$(cat /fixture/client.password)"
    tool user create phase2http --random-password
    tool spn add HTTP/web.adphase2.test phase2http
    tool domain exportkeytab /fixture/client.keytab --principal=phase2user@ADPHASE2.TEST
    tool domain exportkeytab /fixture/service.keytab --principal=HTTP/web.adphase2.test@ADPHASE2.TEST
    chmod 600 /fixture/client.keytab /fixture/service.keytab
' || { echo 'Could not provision the Samba AD test realm and principals.' >&2; exit 1; }

docker exec -d "$container" sh -c '
    umask 077
    exec samba -i --configfile=/fixture/ad/etc/smb.conf --option="posix:eadb = /fixture/eadb.tdb" >/fixture/samba.log 2>&1
'
docker exec -i "$container" python3 - <<'PY'
import socket
import time

for _ in range(60):
    try:
        with socket.create_connection(("127.0.0.1", 88), timeout=0.25):
            break
    except OSError:
        time.sleep(0.25)
else:
    raise SystemExit("Samba KDC did not open TCP port 88.")
PY

docker exec -i "$container" sh -s <<'SH'
set -eu
umask 077
export KRB5_CONFIG=/fixture/mit.conf
cat >"$KRB5_CONFIG" <<'CONF'
[libdefaults]
 default_realm = ADPHASE2.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 noaddresses = true
 udp_preference_limit = 1
[realms]
 ADPHASE2.TEST = {
  kdc = 127.0.0.1
 }
CONF
for mode in password keytab; do
    export KRB5CCNAME=FILE:/fixture/mit-$mode.ccache
    if [ "$mode" = password ]; then
        kinit phase2user@ADPHASE2.TEST </fixture/client.password >/fixture/kinit.log 2>&1 || {
            echo 'MIT password login failed.' >&2
            exit 1
        }
    else
        kinit -k -t /fixture/client.keytab phase2user@ADPHASE2.TEST
    fi
    printf 'MIT %s AS/TGS and service keytab verification\n' "$mode"
    kvno -k /fixture/service.keytab HTTP/web.adphase2.test@ADPHASE2.TEST
    klist -e | sed -n -e '/^Default principal:/p' -e 's/^.*\(Etype (skey, tkt):.*\)$/\1/p'
    kdestroy
done
SH

for setting in "${!KERBEROS_TEST_@}"; do unset "$setting"; done
for file in client.password client.keytab service.keytab; do
    docker exec "$container" cat "/fixture/$file" >"$work/credentials/$file"
done
KERBEROS_TEST_KDC=$(docker port "$container" 88/tcp)
export KERBEROS_TEST_KDC
export KERBEROS_TEST_REALM=ADPHASE2.TEST KERBEROS_TEST_USERNAME=phase2user KERBEROS_TEST_SERVICE=HTTP/web.adphase2.test
export KERBEROS_TEST_PASSWORD=$(<"$work/credentials/client.password")
export KERBEROS_TEST_CLIENT_KEYTAB="$work/credentials/client.keytab"
export KERBEROS_TEST_SERVICE_KEYTAB="$work/credentials/service.keytab"
export KERBEROS_TEST_EXPECT_PAC=1

dotnet run --project "$work/source/tests/Kerberos.Tests" -c Release | sed '/^Verified PAC with /d'

mkdir "$work/source/probe"
cp "$here/samba-ad-probe.cs" "$work/source/probe/Program.cs"
cat >"$work/source/probe/Probe.csproj" <<'XML'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="../src/Kerberos/Kerberos.csproj" />
  </ItemGroup>
</Project>
XML
dotnet run --project "$work/source/probe" -c Release
