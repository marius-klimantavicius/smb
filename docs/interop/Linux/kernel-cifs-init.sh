#!/bin/busybox sh
set -eu

trap 'echo "guest shutdown"; poweroff -f' EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
hostname kernel-cifs-probe
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0

while read -r module; do
    insmod "/modules/$module"
done </modules/load-order

uname -r
mount.cifs -V
printf 'Guest CIFS module version '
cat /sys/module/cifs/version
sha256sum /payload.bin

mount_probe() {
    timeout 20 mount.cifs "//$address/share" /mnt/smb \
        -o "credentials=$1,port=1445,vers=3.02,sec=ntlmsspi,cache=none,nosharesock,nodfs"
}

file_probe() {
    cp /payload.bin /mnt/smb/probe.bin || { echo "create/write failed"; return 1; }
    echo "create/write passed"
    cat /mnt/smb/probe.bin >/readback.bin || { echo "read failed"; return 1; }
    cmp /payload.bin /readback.bin || { echo "byte comparison failed"; return 1; }
    sha256sum /readback.bin
    rm /mnt/smb/probe.bin || { echo "remove failed"; return 1; }
    listing=$(ls -A /mnt/smb) || { echo "listing after removal failed"; return 1; }
    test -z "$listing" || { echo "share still contains: $listing"; return 1; }
    echo "remove and empty listing passed"
}

run_case() {
    name=$1
    address=$2
    echo "=== $name //$address/share:1445 ==="
    if mount_probe /bad-credentials; then
        umount /mnt/smb
        echo "RESULT $name unexpected-bad-password-mount"
        return
    else
        echo "bad-password mount exit=$?"
    fi
    if mount_probe /credentials; then
        awk '$2 == "/mnt/smb"' /proc/mounts
        if file_probe; then
            echo "RESULT $name pass"
        else
            echo "RESULT $name file-workflow-failed"
        fi
        umount /mnt/smb
        echo "unmount passed"
    else
        echo "valid-password mount exit=$?"
        echo "RESULT $name mount-failed"
    fi
}

run_case Samba 10.0.2.102
run_case Go 10.0.2.100
run_case CSharp 10.0.2.101
dmesg | grep -E 'CIFS:|SMB:' | sed 's/blob signature incorrect.*/blob signature incorrect/' || true
for attempt in 1 2 3; do
    if rmmod cifs 2>/dev/null; then
        echo "guest CIFS unloaded"
        break
    fi
    sleep 1
done
echo "guest checks complete"
