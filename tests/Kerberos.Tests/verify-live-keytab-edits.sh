#!/usr/bin/env bash
set -euo pipefail
umask 077
ulimit -c 0

cd "$(dirname "$0")/../.."
repo=$PWD
work=$(mktemp -d -t smb-keytab-edits.XXXXXXXX)
fixture=${work##*/}
cleanup() {
    docker rm -f "$fixture" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

export GOWORK=off GOTOOLCHAIN=go1.22.2 NUGET_PACKAGES="$work/package-cache"
upstream=$(go mod download -json github.com/jcmturner/gokrb5/v8@v8.4.4 | python3 -c '
import json
import sys
module = json.load(sys.stdin)
if module["Sum"] != "h1:x1Sv4HaTpepFkXbt2IkL29DXRf8sOfZXo8eRKh687T8=":
    sys.exit("Unexpected gokrb5 module checksum")
print(module["Dir"])
')
go -C "$upstream" build -mod=readonly -o "$work/oracle" \
    "$repo/tests/Kerberos.Tests/Reference/live_keytab_edits_oracle.go"

mkdir "$work/feed" "$work/realm"
dotnet restore src/Kerberos --locked-mode --source "$work/feed" --artifacts-path "$work/library" -p:Configuration=Release
dotnet pack src/Kerberos -c Release --no-restore --artifacts-path "$work/library" \
    -o "$work/feed" -p:PackageVersion=0.0.0-keytab-local
dotnet new console --output "$work/consumer" --framework net10.0 --no-restore
cp tests/packaging/KerberosConsumer.cs "$work/consumer/Program.cs"
dotnet add "$work/consumer" package Kerberos --version 0.0.0-keytab-local --no-restore
dotnet restore "$work/consumer" --source "$work/feed"
dotnet build "$work/consumer" -c Release --no-restore

cat > "$work/realm/kdc.conf" <<'EOF'
[kdcdefaults]
    kdc_ports = 10088
    kdc_tcp_ports = 10088
[realms]
    KEYTAB.TEST = {
        database_name = /fixture/principal
        key_stash_file = /fixture/stash
        supported_enctypes = aes256-cts-hmac-sha1-96:normal
    }
EOF
cat > "$work/realm/krb5.conf" <<'EOF'
[libdefaults]
    default_realm = KEYTAB.TEST
    dns_lookup_kdc = false
    dns_lookup_realm = false
    noaddresses = true
    udp_preference_limit = 1
    default_tkt_enctypes = aes256-cts-hmac-sha1-96
    default_tgs_enctypes = aes256-cts-hmac-sha1-96
[realms]
    KEYTAB.TEST = {
        kdc = 127.0.0.1:10088
    }
EOF
image=docker.io/jcmturner/gokrb5@sha256:0df1171d24e0bf4ac6add6ca6f4a604f69e5d8c0891f01e158d7ad870cde95a7
docker run -d --name "$fixture" --user "$(id -u):$(id -g)" -p 127.0.0.1::10088/tcp \
    --mount "type=bind,source=$work/realm,target=/fixture" \
    -e KRB5_CONFIG=/fixture/krb5.conf -e KRB5_KDC_PROFILE=/fixture/kdc.conf \
    -e KRB5CCNAME=FILE:/fixture/native.ccache --entrypoint /bin/sh "$image" -ec '
        umask 077
        ulimit -c 0
        master=$(od -An -N32 -tx1 /dev/urandom | tr -d " \n")
        kdb5_util create -s -P "$master"
        for principal in app-user HTTP/host.keytab.test unused HTTP/backup.keytab.test; do
            kadmin.local -p kadmin/admin -q "addprinc -randkey +requires_preauth $principal"
        done
        kadmin.local -p kadmin/admin -q "ktadd -norandkey -k /fixture/issued.keytab app-user HTTP/host.keytab.test unused"
        kadmin.local -p kadmin/admin -q "ktadd -norandkey -k /fixture/extra.keytab HTTP/backup.keytab.test"
        exec krb5kdc -n -P /fixture/kdc.pid
    ' >/dev/null

for attempt in {1..20}; do
    if docker exec "$fixture" kinit -k -t /fixture/issued.keytab app-user@KEYTAB.TEST 2>/dev/null; then
        break
    fi
    if (( attempt == 20 )); then
        docker logs "$fixture" >&2
        exit 1
    fi
    sleep 0.25
done
docker exec "$fixture" krb5-config --version
docker exec "$fixture" kvno -k /fixture/issued.keytab HTTP/host.keytab.test@KEYTAB.TEST
endpoint=$(docker port "$fixture" 10088/tcp)
sed "s/127\.0\.0\.1:10088/$endpoint/" "$work/realm/krb5.conf" > "$work/host.conf"
inputs=("$work/host.conf" "$work/realm/issued.keytab" "$work/realm/extra.keytab")
timeout 45s "$work/oracle" "${inputs[@]}" > "$work/go.tsv"
dotnet "$work/consumer/bin/Release/net10.0/consumer.dll" --live-keytab-edits "${inputs[@]}" > "$work/managed.tsv"
diff -u "$work/go.tsv" "$work/managed.tsv"
cat "$work/managed.tsv"
