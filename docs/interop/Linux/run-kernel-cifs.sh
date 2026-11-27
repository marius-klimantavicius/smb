#!/usr/bin/env bash
# Run the Linux CIFS client in a diskless KVM guest.
set -euo pipefail

if (($# < 2)); then
    echo "Usage: $0 CSHARP_GIT_REVISION SAMBA_IMAGE [--matched-signing|--encrypted] [--kernel-only] [--require-managed-pass]" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
candidate=$(git -C "$repo" rev-parse --verify "$1^{commit}")
samba_image=$2
shift 2
profile=
kernel_only=false
check_options=()
for option in "$@"; do
    case $option in
        --matched-signing|--encrypted)
            if [[ -n $profile ]]; then
                echo "Select one protection profile" >&2
                exit 2
            fi
            profile=$option
            ;;
        --kernel-only) kernel_only=true ;;
        --require-managed-pass) check_options+=(--require-managed-pass) ;;
        *) echo "Unknown option: $option" >&2; exit 2 ;;
    esac
done
host_mode=ntlm-auth
managed_signing=()
samba_signing=mandatory
samba_encryption=default
protection=sign
case $profile in
    "") managed_signing=(--require-signing) ;;
    --matched-signing)
        samba_signing=auto
        samba_encryption=off
        check_options+=(--matched-security)
        ;;
    --encrypted)
        host_mode=encrypted
        protection=encrypt
        samba_signing=auto
        samba_encryption=required
        check_options+=(--matched-security)
        ;;
esac
release=6.8.0-138-generic
go_pin=d07dc723a2926177b4bc20c806d95cb2c3b1c70a
export GOTOOLCHAIN=go1.26.0
fixture=$(mktemp -d /tmp/smb-kernel-mount.XXXXXXXX)
container="kernel-cifs-${fixture##*.}"
pids=()
samba_started=false
ports_started=false
ports='( sport = :31145 or sport = :32145 or sport = :30145 or sport = :31146 or sport = :32146 or sport = :30146 )'

cleanup() {
    local result=$?
    trap - EXIT
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    if "$samba_started"; then
        if docker rm -fv "$container" >/dev/null; then
            echo "Samba control container removed"
        else
            result=1
        fi
    fi
    if "$ports_started"; then
        if [[ -z $(ss -ltnH "$ports") ]]; then
            echo "Fixture listeners closed"
        else
            ss -ltnH "$ports" >&2
            result=1
        fi
    fi
    rm -rf -- "$fixture" || result=1
    if [[ ! -e "$fixture" ]]; then echo "temporary fixture removed"; fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

host_cifs() {
    for path in /proc/modules /proc/filesystems /proc/self/mountinfo; do
        if grep -Eiq '(^|[[:space:]])(cifs|smb3)([[:space:]]|$)' "$path"; then
            echo "$path: CIFS present"
        else
            echo "$path: CIFS absent"
        fi
    done
}

download_package() {
    local name=$1 path=$2 digest=$3
    curl --fail --silent --show-error --location --connect-timeout 15 --max-time 300 --retry 2 \
        "https://archive.ubuntu.com/ubuntu/pool/main/$path" -o "$fixture/$name.deb"
    (cd "$fixture" && sha256sum --check <<<"$digest  $name.deb")
    dpkg-deb -x "$fixture/$name.deb" "$fixture/$name"
}

echo "Run started $(date -u +%FT%TZ)"
echo "Host kernel $(uname -r)"
host_cifs
qemu-system-x86_64 --version | sed -n '1p'
dpkg-query -W busybox-static "linux-modules-$release" "linux-modules-extra-$release"
download_package kernel \
    l/linux-signed/linux-image-6.8.0-138-generic_6.8.0-138.138_amd64.deb \
    7093879c9dad61fb24bb5a0247d8dd1ea444c4854492a9b3669175624cd04bda
download_package cifs-utils \
    c/cifs-utils/cifs-utils_7.0-2ubuntu0.6_amd64.deb \
    21e900803a525a917e9f16d216abc607e32e9dbd86b61483fec5958285c19852
if ! "$kernel_only"; then
    download_package smbclient \
        s/samba/smbclient_4.19.5+dfsg-4ubuntu9.8_amd64.deb \
        ab520b31809a9da1a898809e085e487248b7939278be5aa0bcec1fc06af1269c
fi
kernel="$fixture/kernel/boot/vmlinuz-$release"
chmod u+r "$kernel"
modinfo -k "$release" -F vermagic cifs | sed 's/[[:space:]]*$//'

echo "Go $go_pin"
go version
go mod download -json "github.com/sonroyaalmerol/go-smb-server@$go_pin" >"$fixture/go-module.json"
go_source=$(python3 - "$fixture/go-module.json" "$go_pin" "$fixture/go-source" <<'PY'
import hashlib
import json
import sys
import zipfile
from pathlib import Path

with open(sys.argv[1]) as file:
    module = json.load(file)
if module["Origin"]["Hash"] != sys.argv[2]:
    raise SystemExit("unexpected Go source revision")
with open(module["Zip"], "rb") as file:
    digest = hashlib.file_digest(file, "sha256").hexdigest()
if digest != "fd3844ffb7b65c92490017a23fb6aa6cafe4f1fd3e83e22ce5c2ab6af208bbf0":
    raise SystemExit("unexpected Go module ZIP digest")
with zipfile.ZipFile(module["Zip"]) as archive:
    archive.extractall(sys.argv[3])
print(Path(sys.argv[3]) / f'{module["Path"]}@{module["Version"]}')
PY
)
(cd "$go_source" && go mod verify && CGO_ENABLED=0 go build -trimpath -o "$fixture/go-host" "./examples/$host_mode")

echo "C# $candidate"
echo ".NET SDK $(dotnet --version)"
dotnet --list-runtimes | awk '/^Microsoft.NETCore.App 10\./'
git -C "$repo" archive "$candidate" | tar -x -C "$fixture" --one-top-level=csharp-source
if ! env MSBuildEnableWorkloadResolver=false dotnet build "$fixture/csharp-source/src/Smb.Host/Smb.Host.csproj" \
        --configuration Release -p:RestoreLockedMode=true --output "$fixture/csharp-bin" >"$fixture/build.log" 2>&1; then
    cat "$fixture/build.log"
    exit 1
fi
tail -5 "$fixture/build.log"

guest="$fixture/guest"
mkdir -p "$guest"/{bin,dev,etc,mnt/smb,modules,proc,sys,tmp}
install -m 755 "$here/kernel-cifs-init.sh" "$guest/init"
install -m 755 "$(command -v busybox)" "$guest/bin/busybox"
for applet in awk cat cmp cp dmesg grep hostname insmod ip mount mv poweroff rm rmmod sed sha256sum sleep stat sync timeout umount uname; do
    ln -s busybox "$guest/bin/$applet"
done
helper="$fixture/cifs-utils/sbin/mount.cifs"
install -m 755 "$helper" "$guest/bin/mount.cifs"
# The GNU ls literal output check preserves the UTF-8 bytes even in the C locale.
install -m 755 /usr/bin/ls "$guest/bin/ls"
ldd "$helper" /usr/bin/ls | awk '/:$/ {next} {for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i}' | sort -u |
    while read -r library; do
        install -D -m 755 "$library" "$guest$library"
    done
printf 'root:x:0:0:root:/:/bin/busybox\n' >"$guest/etc/passwd"
ln -s /proc/mounts "$guest/etc/mtab"
umask 077
printf 'username=alice\ndomain=WORKGROUP\npassword=secret\n' >"$guest/credentials"
sed 's/password=.*/password=wrong-fixture-password/' "$guest/credentials" >"$guest/bad-credentials"
printf '%s\n' "$protection" >"$guest/protection"
python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)) * 8192)' >"$guest/payload.bin"
for module in nls_utf8 cmac ccm cifs; do
    modprobe -S "$release" --show-depends "$module"
done | awk '$1 == "insmod" { print $2 }' |
    while read -r module; do
        name=${module##*/}
        case "$name" in
            *.ko.zst) name=${name%.zst}; zstd -qdc "$module" >"$guest/modules/$name" ;;
            *.ko) cp "$module" "$guest/modules/$name" ;;
            *) echo "Unsupported module format: $module" >&2; exit 1 ;;
        esac
        printf '%s\n' "$name"
    done >"$guest/modules/load-order"
grep -qx cifs.ko "$guest/modules/load-order"
(cd "$guest" && find . -print0 | cpio --quiet -o -0 -H newc --owner +0:+0 | gzip -1) >"$fixture/initramfs.cpio.gz"

mkdir "$fixture"/{go-share,cs-share,samba}
cat >"$fixture/samba/start.sh" <<'SAMBA'
set -eu
umask 022
cd /tmp
mkdir control
cd control
mkdir share private state lock cache pid ncalrpc
useradd --no-create-home alice
chown alice:alice /tmp/control/share
cat >/tmp/control/smb.conf <<CONF
[global]
server role = standalone server
workgroup = WORKGROUP
security = user
passdb backend = tdbsam
ntlm auth = ntlmv2-only
map to guest = never
server signing = $1
server smb encrypt = $2
server min protocol = SMB3_02
server max protocol = SMB3_02
interfaces = 127.0.0.1
bind interfaces only = yes
smb ports = 1445
disable netbios = yes
private dir = /tmp/control/private
state directory = /tmp/control/state
lock directory = /tmp/control/lock
cache directory = /tmp/control/cache
pid directory = /tmp/control/pid
ncalrpc dir = /tmp/control/ncalrpc
log file = /tmp/control/log.%m
[share]
path = /tmp/control/share
read only = no
valid users = alice
CONF
printf 'secret\nsecret\n' | smbpasswd -c /tmp/control/smb.conf -s -a alice
smbd -F --no-process-group --debug-stdout -d 1 -s /tmp/control/smb.conf &
exec python3 -u - <<'PY'
import asyncio
import os
import socket

async def relay(client, upstream):
    server, downstream = await asyncio.open_connection("127.0.0.1", 1445)

    async def copy(reader, writer):
        try:
            while packet := await reader.read(65536):
                writer.write(packet)
                await writer.drain()
        finally:
            writer.close()

    await asyncio.gather(copy(client, downstream), copy(server, upstream))

async def main():
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", 1445), timeout=0.1):
                break
        except OSError:
            await asyncio.sleep(0.1)
    else:
        raise SystemExit("smbd did not start")
    listener = await asyncio.start_unix_server(relay, "/fixture/smb.sock")
    # The host fixture directory is private to the calling UID.
    os.chmod("/fixture/smb.sock", 0o666)
    await listener.serve_forever()

asyncio.run(main())
PY
SAMBA

# Reserve only fixture loopback ports. The Samba container has its own loopback.
if [[ -n $(ss -ltnH "$ports") ]]; then
    echo "A fixture port is already in use" >&2
    exit 1
fi
ports_started=true
"$fixture/go-host" -addr 127.0.0.1:31145 -dir "$fixture/go-share" >"$fixture/go.log" 2>&1 &
pids+=("$!")
dotnet "$fixture/csharp-bin/Smb.Host.dll" "$host_mode" --addr 127.0.0.1:32145 \
    --dir "$fixture/cs-share" --dialect 0302 "${managed_signing[@]}" >"$fixture/cs.log" 2>&1 &
pids+=("$!")
# Use a separate disposable mount and network namespace for smbd and its passdb.
docker run -d --network none --name "$container" \
    --mount "type=bind,src=$fixture/samba,dst=/fixture" --entrypoint /bin/sh \
    "$samba_image" /fixture/start.sh "$samba_signing" "$samba_encryption" >/dev/null
samba_started=true
echo "Samba image $(docker image inspect "$samba_image" --format '{{.Id}}')"
docker exec "$container" dpkg-query -W samba
for ((attempt=0; attempt<80; attempt++)); do
    [[ -S $fixture/samba/smb.sock ]] && break
    sleep 0.1
done
if [[ ! -S $fixture/samba/smb.sock ]]; then
    docker logs "$container"
    exit 1
fi
socat TCP-LISTEN:30145,bind=127.0.0.1,reuseaddr,fork "UNIX-CONNECT:$fixture/samba/smb.sock" >"$fixture/relay.log" 2>&1 &
pids+=("$!")
python3 "$here/observe.py" --bind 127.0.0.1 --live \
    31146:127.0.0.1:31145 32146:127.0.0.1:32145 30146:127.0.0.1:30145 >"$fixture/wire.log" 2>&1 &
pids+=("$!")

for port in 31145 32145 30145 31146 32146 30146; do
    for ((attempt=0; attempt<50; attempt++)); do
        [[ -n $(ss -ltnH "sport = :$port") ]] && break
        sleep 0.1
    done
    if [[ -z $(ss -ltnH "sport = :$port") ]]; then
        cat "$fixture"/{go,cs,relay,wire}.log
        exit 1
    fi
done

echo "=== Guest kernel mount probes ==="
echo "Profile $protection (Samba signing=$samba_signing, session encryption=$samba_encryption)"
network=user,id=fixture,restrict=on
network+=,guestfwd=tcp:10.0.2.100:1445-cmd:nc\ -N\ 127.0.0.1\ 31146
network+=,guestfwd=tcp:10.0.2.101:1445-cmd:nc\ -N\ 127.0.0.1\ 32146
network+=,guestfwd=tcp:10.0.2.102:1445-cmd:nc\ -N\ 127.0.0.1\ 30146
timeout --kill-after=5s 180 qemu-system-x86_64 -accel kvm -nodefaults -no-reboot \
    -display none -monitor none -serial stdio -m 256 -smp 1 \
    -kernel "$kernel" -initrd "$fixture/initramfs.cpio.gz" \
    -append 'console=ttyS0 quiet panic=1 net.ifnames=0' \
    -netdev "$network" -device virtio-net-pci,netdev=fixture | tr -d '\r' | tee "$fixture/guest.log"

echo "=== Kernel guest SMB headers ==="
cp "$fixture/wire.log" "$fixture/guest-wire.log"
cat "$fixture/guest-wire.log"
if ! "$kernel_only"; then
    wire_lines=$(wc -l <"$fixture/guest-wire.log")
    echo "=== smbclient tree controls ($protection) ==="
    client="$fixture/smbclient/usr/bin/smbclient"
    "$client" --version
    for endpoint in Go:31146 CSharp:32146 Samba:30146; do
        echo "${endpoint%:*}"
        if timeout 15 "$client" //127.0.0.1/share -p "${endpoint#*:}" \
            -s /dev/null -A "$guest/credentials" --use-kerberos=off --client-protection="$protection" \
            -m SMB3_02 --option='client min protocol=SMB3_02' -c 'quit'; then
            echo "smbclient tree passed"
        else
            echo "smbclient exit=$?"
        fi
    done
    echo "=== smbclient SMB headers ==="
    tail -n "+$((wire_lines + 1))" "$fixture/wire.log"
fi

backends_empty=true
for share in go-share cs-share; do
    remaining=$(find "$fixture/$share" -mindepth 1 -printf '%P\n')
    echo "$share backend after probes: ${remaining:-empty}"
    if [[ -n $remaining ]]; then backends_empty=false; fi
done
remaining=$(docker exec "$container" ls -A /tmp/control/share)
echo "Samba backend after probes: ${remaining:-empty}"
if [[ -n $remaining ]]; then backends_empty=false; fi
echo "Host CIFS state after guest exit"
host_cifs

python3 "$here/check-kernel-cifs.py" "$protection" "$fixture/guest.log" "$fixture/guest-wire.log" "${check_options[@]}"
"$backends_empty"
