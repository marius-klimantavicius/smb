#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run as the operator of the read-only source guests in /mnt/storage/VM.md.
base22=/mnt/storage/windows/ws2022-eval
base25=/mnt/storage/containers/wc2025/run-20261118113727850/guest
home_port=23721
resource_port=23722
[[ $# -ge 2 ]] || { echo "Usage: $0 start|status|stop|ps RUN_DIR [home|resource SCRIPT [STDIN_FILE]]" >&2; exit 2; }
action=$1
run=$(realpath -m -- "$2")
shift 2

guest_ssh() {
    ssh -F "$run/ssh.config" -T "$@"
}

qmp() {
    python3 - "$run/$1.qmp" "$2" <<'PY'
import json
import socket
import sys

with socket.socket(socket.AF_UNIX) as channel:
    channel.settimeout(5)
    channel.connect(sys.argv[1])
    with channel.makefile("rwb") as wire:
        assert "QMP" in json.loads(wire.readline())
        for command in ("qmp_capabilities", sys.argv[2]):
            wire.write(json.dumps({"execute": command}).encode() + b"\n")
            wire.flush()
            while True:
                message = json.loads(wire.readline())
                if "error" in message:
                    raise RuntimeError(message["error"])
                if "return" in message:
                    break
        print(json.dumps(message["return"]))
PY
}

start_vm() {
    local role=$1 admin_mac=$2 private_mac=$3 port=$4
    shift 4
    qemu-system-x86_64 -name "smb-ad-trust-$role" -machine q35,accel=kvm \
        -cpu host,hv_relaxed=on,hv_vapic=on,hv_spinlocks=0x1fff,hv_time=on \
        -smp 4,sockets=1,cores=4,threads=1 -m 6144 -rtc base=utc,clock=host \
        -drive "file=$run/$role.qcow2,if=ide,index=0,media=disk,format=qcow2,cache=writeback" \
        -netdev "user,id=admin,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:$port-:22" \
        -device "e1000,netdev=admin,mac=$admin_mac" \
        -device "e1000,netdev=lan,mac=$private_mac" \
        -display "vnc=unix:$run/$role.vnc" -serial none -monitor none -boot order=c \
        -qmp "unix:$run/$role.qmp,server=on,wait=off" \
        -daemonize -pidfile "$run/$role.pid" "$@"
}

case "$action" in
start)
    # Require a new run directory, and check the shared bases before taking
    # read-only backing locks. Never open a base as a writable guest disk.
    [[ $("$base22/vm" status) == off ]] || { echo 'Shared 2022 VM is active' >&2; exit 1; }
    if [[ -S $base25/net/qmp.sock ]] && ss -xlH | rg -F "$base25/net/qmp.sock" >/dev/null; then
        python3 "$base25/vm-qmp.py" query-status >&2
        echo 'Shared 2025 VM is active' >&2
        exit 1
    fi
    for port in 22022 22025 "$home_port" "$resource_port"; do
        [[ -z $(ss -ltnH "sport = :$port") ]] || { echo "Port $port is in use" >&2; exit 1; }
    done
    mkdir -m 700 -- "$run"
    qemu-img create -q -f qcow2 -F qcow2 -b "$base22/system.qcow2" "$run/home.qcow2"
    qemu-img create -q -f qcow2 -F qcow2 -b "$base25/system.qcow2" "$run/resource.qcow2"
    cp -- "$base25/OVMF_VARS.fd" "$run/OVMF_VARS.fd"
    cat >"$run/ssh.config" <<CONF
Host home home-domain
    Port $home_port
    HostKeyAlias [127.0.0.1]:22022
    IdentityFile $base22/identity
    UserKnownHostsFile $base22/known_hosts
Host resource resource-domain
    Port $resource_port
    HostKeyAlias [127.0.0.1]:22025
    IdentityFile $base25/net/identity
    UserKnownHostsFile $base25/net/known_hosts
Host home-domain
    User administrator@home.trust.test
Host resource-domain
    User administrator@resource.trust.test
Host *
    HostName 127.0.0.1
    User Administrator
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    BatchMode yes
    ConnectTimeout 5
    LogLevel ERROR
CONF
    start_vm home 52:54:00:22:20:26 52:54:00:74:21:10 "$home_port" \
        -netdev "stream,id=lan,server=on,addr.type=unix,addr.path=$run/lan.sock"
    if ! start_vm resource 52:54:00:25:11:18 52:54:00:74:21:20 "$resource_port" \
        -netdev "stream,id=lan,server=off,addr.type=unix,addr.path=$run/lan.sock" \
        -drive if=pflash,unit=0,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
        -drive "if=pflash,unit=1,format=raw,file=$run/OVMF_VARS.fd"; then
        qmp home system_powerdown
        exit 1
    fi
    ;;
status)
    for role in home resource; do
        printf '%s ' "$role"
        if [[ -f $run/$role.pid ]]; then qmp "$role" query-status; else echo off; fi
    done
    ;;
stop)
    for role in home resource; do
        if [[ -f $run/$role.pid ]] &&
            ! guest_ssh "$role-domain" 'shutdown.exe /s /t 0' &&
            ! guest_ssh "$role" 'shutdown.exe /s /t 0'; then
            qmp "$role" system_powerdown
        fi
    done
    ;;
ps)
    [[ $# == 2 || $# == 3 ]]
    case "$1" in home|resource|home-domain|resource-domain) ;; *) exit 2 ;; esac
    encoded=$(iconv -f UTF-8 -t UTF-16LE "$2" | base64 -w0)
    if [[ $# == 3 ]]; then exec <"$3"; else exec </dev/null; fi
    guest_ssh "$1" "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded; exit \$LASTEXITCODE"
    ;;
*)
    exit 2
    ;;
esac
