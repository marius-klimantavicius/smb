#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
    cat >&2 <<EOF
Usage:
  $0 start RUN_DIR HOME_DISK RESOURCE_DISK OVMF_CODE OVMF_VARS SSH_CONFIG
  $0 status|stop RUN_DIR
  $0 ps RUN_DIR ROLE SCRIPT [STDIN_FILE]
EOF
    exit 2
}

[[ $# -ge 2 ]] || usage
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
    [[ $# == 5 ]] || usage
    home_disk=$(realpath -e -- "$1")
    resource_disk=$(realpath -e -- "$2")
    ovmf_code=$(realpath -e -- "$3")
    ovmf_vars=$(realpath -e -- "$4")
    ssh_config=$(realpath -e -- "$5")
    for file in "$home_disk" "$resource_disk" "$ovmf_code" "$ovmf_vars" "$ssh_config"; do
        [[ -f $file && -r $file ]] || { echo "Expected a readable file: $file" >&2; exit 1; }
    done
    home_port=23721
    resource_port=23722
    for port in "$home_port" "$resource_port"; do
        listeners=$(ss -ltnH "sport = :$port")
        [[ -z $listeners ]] || { echo "Port $port is in use" >&2; exit 1; }
    done
    # The source guests must be powered off. QEMU opens their disks read-only as backing files.
    mkdir -m 700 -- "$run"
    qemu-img create -q -f qcow2 -F qcow2 -b "$home_disk" "$run/home.qcow2"
    qemu-img create -q -f qcow2 -F qcow2 -b "$resource_disk" "$run/resource.qcow2"
    cp -- "$ovmf_vars" "$run/OVMF_VARS.fd"
    cp -- "$ssh_config" "$run/ssh.config"
    start_vm home 52:54:00:22:20:26 52:54:00:74:21:10 "$home_port" \
        -netdev "stream,id=lan,server=on,addr.type=unix,addr.path=$run/lan.sock"
    if ! start_vm resource 52:54:00:25:11:18 52:54:00:74:21:20 "$resource_port" \
        -netdev "stream,id=lan,server=off,addr.type=unix,addr.path=$run/lan.sock" \
        -drive "if=pflash,unit=0,format=raw,readonly=on,file=$ovmf_code" \
        -drive "if=pflash,unit=1,format=raw,file=$run/OVMF_VARS.fd"; then
        qmp home system_powerdown
        exit 1
    fi
    ;;
status)
    [[ $# == 0 ]] || usage
    for role in home resource; do
        printf '%s ' "$role"
        if [[ -f $run/$role.pid ]]; then qmp "$role" query-status; else echo off; fi
    done
    ;;
stop)
    [[ $# == 0 ]] || usage
    for role in home resource; do
        if [[ -f $run/$role.pid ]] &&
            ! guest_ssh "$role-domain" 'shutdown.exe /s /t 0' &&
            ! guest_ssh "$role" 'shutdown.exe /s /t 0'; then
            qmp "$role" system_powerdown
        fi
    done
    ;;
ps)
    [[ $# == 2 || $# == 3 ]] || usage
    case "$1" in home|resource|home-domain|resource-domain) ;; *) usage ;; esac
    encoded=$(iconv -f UTF-8 -t UTF-16LE "$2" | base64 -w0)
    if [[ $# == 3 ]]; then exec <"$3"; else exec </dev/null; fi
    guest_ssh "$1" "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded; exit \$LASTEXITCODE"
    ;;
*)
    usage
    ;;
esac
