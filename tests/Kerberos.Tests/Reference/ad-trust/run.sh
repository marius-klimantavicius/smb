#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 1 ]]; then
    printf 'Usage: %s /path/to/pinned/gokrb5/v8\n' "$0" >&2
    exit 2
fi
gokrb5=$(realpath "$1")
fixture=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(cd -- "$fixture/../../../.." && pwd)
dotnet_root=$(dirname -- "$(readlink -f -- "$(command -v dotnet)")")
stage=$(mktemp -d)
suffix=${stage##*.}
name="smb-ad-trust-${suffix,,}"
image="$name"
home="$name-home"
resource="$name-resource"

cleanup() {
    docker rm -f "$home" "$resource" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

go version
dotnet --version
git -C "$repo" rev-parse --short HEAD
mkdir "$stage/bin"
(cd -- "$gokrb5" && CGO_ENABLED=0 go build -mod=readonly -o "$stage/bin/gokrb5" "$fixture/client.go")
cp -- "$fixture/probe.cs.txt" "$stage/Program.cs"
cat >"$stage/AdTrust.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="$(KerberosProject)" />
  </ItemGroup>
</Project>
EOF
dotnet build "$stage/AdTrust.csproj" --configuration Release --output "$stage/bin" --nologo \
    -p:KerberosProject="$repo/src/Kerberos/Kerberos.csproj"

docker build --quiet --tag "$image" "$fixture"
docker network create --internal "$name" >/dev/null
docker run -d --name "$home" --hostname home-dc --network "$name" "$image" sleep infinity >/dev/null
docker run -d --name "$resource" --hostname resource-dc --network "$name" \
    --mount "type=bind,source=$dotnet_root,target=/opt/dotnet,readonly" \
    --mount "type=bind,source=$stage/bin,target=/fixture,readonly" "$image" sleep infinity >/dev/null
home_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$home")
resource_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$resource")

provision() {
    docker exec -i "$1" bash -s -- "$2" "$3" "$4" <<'EOF'
set -euo pipefail
umask 077
realm=$1
address=$2
peer=$3
netbios=${realm%%.*}
printf 'nameserver %s\n' "$address" >/etc/resolv.conf
admin="Test-Only-$(python3 -c 'import secrets; print(secrets.token_hex(24))')Aa1!"
printf 'username = Administrator\npassword = %s\ndomain = %s\n' "$admin" "$netbios" >/tmp/admin.auth
samba-tool domain provision --server-role=dc --realm="$realm" --domain="$netbios" \
    --host-name="$(hostname)" --host-ip="$address" --targetdir=/tmp/ad --adminpass="$admin" \
    --option="posix:eadb=/tmp/ad/private/eadb.tdb" --option="dns forwarder=$peer" \
    --quiet >/tmp/provision.log 2>&1 || {
        tail -30 /tmp/provision.log
        exit 1
    }
samba --configfile=/tmp/ad/etc/smb.conf --daemon
printf 'Provisioned %s\n' "$realm"
EOF
}

docker exec "$home" samba --version
docker exec "$home" dpkg-query -W samba
docker exec "$resource" /opt/dotnet/dotnet --list-runtimes | grep '^Microsoft.NETCore.App 10\.'
provision "$home" HOME.TRUST.TEST "$home_ip" "$resource_ip"
provision "$resource" RESOURCE.TRUST.TEST "$resource_ip" "$home_ip"

await_dns() {
    local container=$1 domain=$2 records
    for ((attempt=0; attempt<15; attempt++)); do
        if records=$(docker exec "$container" dig +short +time=1 +tries=1 \
            SRV "_ldap._tcp.dc._msdcs.$domain") && [[ $records == *".$domain." ]]; then
            return 0
        fi
        sleep 1
    done
    printf 'AD discovery failed for %s\n' "$domain" >&2
    return 1
}

await_dns "$home" home.trust.test
await_dns "$resource" resource.trust.test
await_dns "$home" resource.trust.test
await_dns "$resource" home.trust.test

admin=/tmp/admin.auth
config=/tmp/ad/etc/smb.conf
docker exec "$resource" cat "$admin" |
    docker exec -i "$home" sh -c 'umask 077; cat >/tmp/resource.auth'
docker exec "$home" samba-tool domain trust create resource.trust.test -s "$config" \
    --type=forest --direction=both --create-location=both \
    --local-dc-authentication-file="$admin" --local-dc-use-kerberos=off \
    --authentication-file=/tmp/resource.auth --use-kerberos=off
docker exec "$home" samba-tool domain trust show resource.trust.test -s "$config"
docker exec "$resource" samba-tool domain trust list -s "$config"

docker exec "$home" samba-tool user create testuser1 --random-password -s "$config"
docker exec "$resource" samba-tool user create trust-http --random-password -s "$config"
docker exec "$resource" samba-tool spn add HTTP/host.resource.trust.test trust-http -s "$config"
docker exec "$resource" samba-tool dns add "$resource_ip" resource.trust.test host A "$resource_ip" \
    -s "$config" --authentication-file="$admin" --use-kerberos=off
docker exec "$home" samba-tool domain exportkeytab /tmp/client.keytab --principal=testuser1 -s "$config"
docker exec "$resource" samba-tool domain exportkeytab /tmp/service.keytab \
    --principal=HTTP/host.resource.trust.test -s "$config"
docker exec "$home" cat /tmp/client.keytab |
    docker exec -i "$resource" sh -c 'umask 077; cat >/tmp/client.keytab'

compare() {
    local route=$1 suite=$2 enctype=$3 result=0 weak_crypto=false
    if [[ $enctype == 23 ]]; then weak_crypto=true; fi
    {
        cat <<EOF
[libdefaults]
 default_realm = HOME.TRUST.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 canonicalize = true
 forwardable = true
 noaddresses = true
 udp_preference_limit = 1
 allow_weak_crypto = $weak_crypto
 default_tkt_enctypes = $suite
 default_tgs_enctypes = $suite
 permitted_enctypes = $suite
[realms]
 HOME.TRUST.TEST = {
  kdc = $home_ip:88
 }
 RESOURCE.TRUST.TEST = {
  kdc = $resource_ip:88
 }
EOF
        if [[ $route == mapped ]]; then
            printf '[domain_realm]\n .resource.trust.test = RESOURCE.TRUST.TEST\n'
        fi
    } | docker exec -i "$resource" sh -c 'cat >/tmp/clients.conf' || return 1
    printf '\n%s %s\n' "$suite" "$route"
    docker exec "$resource" /opt/dotnet/dotnet /fixture/AdTrust.dll /tmp/clients.conf "$enctype" || result=$?
    if [[ $enctype == 23 && $result == 14 ]]; then
        printf 'RC4-only profile rejected by the KDC for both clients\n'
        return 0
    fi
    return "$result"
}

result=0
compare mapped rc4-hmac 23 || result=1
compare mapped aes256-cts-hmac-sha1-96 18 || result=1
compare referral aes256-cts-hmac-sha1-96 18 || result=1
exit "$result"
