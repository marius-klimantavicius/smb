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
protection=$(cat /protection)
mount_options=port=1445,vers=3.02,sec=ntlmsspi,cache=none,nosharesock,nodfs,iocharset=utf8
if [ "$protection" = encrypt ]; then
    mount_options=$mount_options,seal
fi

mount_probe() {
    timeout 20 mount.cifs "//$address/share" /mnt/smb \
        -o "credentials=$1,$mount_options"
}

file_probe() {
    cp /payload.bin /mnt/smb/probe.bin || { echo "create/write failed"; return 1; }
    echo "create/write passed"
    sync /mnt/smb/probe.bin || { echo "flush failed"; return 1; }
    echo "flush passed"
    cat /mnt/smb/probe.bin >/readback.bin || { echo "read failed"; return 1; }
    cmp /payload.bin /readback.bin || { echo "byte comparison failed"; return 1; }
    sha256sum /readback.bin
    size=$(stat -c '%s' /mnt/smb/probe.bin) || { echo "stat failed"; return 1; }
    test "$size" = 2097152 || { echo "unexpected file size: $size"; return 1; }
    echo "stat passed (size=$size)"
    mv /mnt/smb/probe.bin /mnt/smb/renamed.bin || { echo "rename failed"; return 1; }
    test ! -e /mnt/smb/probe.bin || { echo "original name still exists"; return 1; }
    echo "rename passed"
    unicode_name='雪.txt'
    cp /dev/null "/mnt/smb/$unicode_name" || { echo "Unicode file creation failed"; return 1; }
    printf '%s\n' renamed.bin "$unicode_name" >/expected-listing
    populated_status=0
    LC_ALL=C /bin/ls -1AN /mnt/smb >/populated-listing || populated_status=$?
    echo "populated listing exit=$populated_status"
    cat /populated-listing
    rm /mnt/smb/renamed.bin "/mnt/smb/$unicode_name" || { echo "remove failed"; return 1; }
    empty_status=0
    LC_ALL=C /bin/ls -1AN /mnt/smb >/empty-listing || empty_status=$?
    echo "empty listing exit=$empty_status"
    cat /empty-listing
    test "$populated_status" = 0 && cmp /expected-listing /populated-listing || return 1
    test "$empty_status" = 0 && test ! -s /empty-listing || return 1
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
