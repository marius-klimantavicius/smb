#!/usr/bin/env bash
set -euo pipefail
umask 077
ulimit -c 0

if (( $# != 2 )); then
    echo "usage: $0 <samba-ad-image> /path/to/pinned/gokrb5/v8" >&2
    exit 2
fi

upstream=$(realpath "$2")
cd "$(dirname "$0")/../.."
work=$(mktemp -d -t smb-client-ad.XXXXXXXX)
network=${work##*/}
container=$network-dc
cleanup() {
    docker rm -f "$container" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

docker network create "$network" >/dev/null
docker run -d --name "$container" --network "$network" --hostname dc.user.gokrb5 \
    -p 127.0.0.1::88/tcp --tmpfs /fixture:mode=0700 --entrypoint sleep "$1" infinity >/dev/null
docker exec "$container" samba --version
docker exec -i "$container" sh -eu <<'SH'
umask 077
samba-tool domain provision --realm=USER.GOKRB5 --domain=USER --host-name=dc --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --targetdir=/fixture/ad --option="posix:eadb = /fixture/eadb.tdb" >/fixture/provision.log 2>&1 \
    || { tail -20 /fixture/provision.log >&2; exit 1; }
conf=/fixture/ad/etc/smb.conf
for name in testuser1 testuser2 testuser3; do
    samba-tool user create "$name" "Disposable-$name-Aa9!" --configfile="$conf"
done
samba-tool spn add HTTP/user2.user.gokrb5 testuser2 --configfile="$conf"
ldbmodify -H /fixture/ad/private/sam.ldb <<'LDIF'
dn: CN=testuser3,CN=Users,DC=user,DC=gokrb5
changetype: modify
replace: userAccountControl
userAccountControl: 4194816

dn: CN=testuser2,CN=Users,DC=user,DC=gokrb5
changetype: modify
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 28
LDIF
ldbsearch -H /fixture/ad/private/sam.ldb -b CN=testuser3,CN=Users,DC=user,DC=gokrb5 -s base userAccountControl |
    grep -Fx 'userAccountControl: 4194816'
samba-tool domain exportkeytab /fixture/testuser3.keytab --principal=testuser3@USER.GOKRB5 --configfile="$conf"
SH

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

endpoint=$(docker port "$container" 88/tcp)
KERBEROS_TEST_CLIENT_AD_TCP=$endpoint dotnet run --project tests/Kerberos.Tests --configuration Release
docker exec "$container" cat /fixture/testuser3.keytab > "$work/testuser3.keytab"
python3 tests/Kerberos.Tests/verify-pinned-client-ad-login.py "$upstream" "$endpoint" USER.GOKRB5 "$work/testuser3.keytab"
