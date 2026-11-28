# Signed SMB 3.0.2 byte-range locks

On Linux amd64, libsmb2 v6.0.0 opened the same disposable file twice through one NTLMv2 session on the managed host. The client and server both required signing. The first handle acquired bytes 0 through 3. The second handle encountered contention, acquired the range after the first handle closed, explicitly unlocked it, and read back the four original bytes. The backing file still contained `lock`. [Client fixture](libsmb2-client.c) · [libsmb2 source at v6.0.0](https://github.com/sahlberg/libsmb2/blob/b9444620ba7f26ed216a663bf2282a9427e36c36/lib/smb2-cmd-lock.c)

```text
owner acquires status=0x00000000
contender conflicts status=0xc0000055
contender acquires after CLOSE status=0x00000000
contender unlocks status=0x00000000
SMB 0x0302 readback matched after unlock
```

The loopback observer recorded security mode `0x0003` in each NEGOTIATE direction, NTLMSSP messages 1 through 3, and signed SESSION_SETUP success. The four LOCK requests were signed, as were the three success replies and the `STATUS_LOCK_NOT_GRANTED` reply. Both CLOSE exchanges and the final READ also carried signatures. The managed test suite separately verifies the LOCK reply signatures and bodies using its NTLMv2 session key. [Wire observer](observe.py) · [Managed NTLMv2 fixture](../../../tests/Smb.Server.Tests/ServerTests.cs#L680)

The .NET SDK 10.0.114 Release solution build completed with zero warnings and errors. All 12 default managed test executables and the full server replay against Go 1.26.0 at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` passed. The replay checks standard multi-element acquisition and unlock, batch rollback, release on CLOSE, and separate-tree and session behavior using disposable shares. [Pinned and managed expectations](../../../tests/Smb.Server.Tests/Reference/README.md#locking-and-oplocks)

## Reproduction

Build the client fixture against libsmb2 v6.0.0 using the existing build recipe. Set `host_dll` to the Release host and `client` to the resulting libsmb2 fixture executable. [Client fixture](libsmb2-client.c) · [libsmb2 build recipe](README.md#reproduction)

```bash
(
set -euo pipefail
scratch=$(mktemp -d)
mkdir "$scratch/share"
printf lock > "$scratch/share/lock.txt"
printf 'WORKGROUP:alice:secret\n' > "$scratch/ntlm-users"
SMB_PASSWORD=secret dotnet "$host_dll" ntlm-auth --addr 127.0.0.1:0 \
    --dir "$scratch/share" --domain WORKGROUP --user alice --dialect 0302 --require-signing \
    > "$scratch/host.log" 2>&1 &
host_pid=$!
trap 'kill "$host_pid" 2>/dev/null || true; wait "$host_pid" 2>/dev/null || true; rm -rf "$scratch"' EXIT

for attempt in {1..50}; do
    port=$(sed -n 's/^SMB server listening on 127\.0\.0\.1://p' "$scratch/host.log")
    if [[ -n $port ]]; then break; fi
    sleep 0.1
done
: "${port:?SMB host did not start}"
NTLM_USER_FILE="$scratch/ntlm-users" timeout 12s "$client" locks \
    "smb://WORKGROUP;alice@127.0.0.1:$port/share/lock.txt?sec=ntlmssp&vers=3.02&sign&timeout=5"
cmp "$scratch/share/lock.txt" <(printf lock)
)
```

To see the header summary, run `observe.py --bind 127.0.0.1 LISTEN:127.0.0.1:PORT` on an available loopback port and use `LISTEN` in the client URL. The observer reports the per-connection counts after the client disconnects.
