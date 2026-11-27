#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
mode=${2:-}
if [[ $# != 1 && ( $# != 2 || ( $mode != --locking-only && $mode != --share-registration-only ) ) ]]; then
    echo "Usage: $0 /path/to/pinned/go-smb-server [--locking-only|--share-registration-only]" >&2
    exit 2
fi
upstream=$(cd "$1" && pwd)
revision=d07dc723a2926177b4bc20c806d95cb2c3b1c70a
if [[ $(git -C "$upstream" rev-parse HEAD) != "$revision" ]]; then
    echo "Expected go-smb-server revision $revision." >&2
    exit 2
fi

fixture=$(mktemp -d)
declare -a children=()
cleanup() {
    for child in "${children[@]}"; do
        kill "$child" 2>/dev/null || true
        wait "$child" 2>/dev/null || true
    done
    rm -rf "$fixture"
}
trap cleanup EXIT
mkdir "$fixture/raw" "$fixture/plain" "$fixture/encrypted" "$fixture/kerberos" "$fixture/locking"

if [[ $mode != --locking-only ]]; then
    dotnet build "$repo/src/Smb.Host/Smb.Host.csproj" -c Release --nologo --artifacts-path "$fixture/managed"
fi
dotnet build "$repo/tests/Smb.Server.Tests/Smb.Server.Tests.csproj" -c Release --nologo --artifacts-path "$fixture/managed"
host="$fixture/managed/bin/Smb.Host/release/Smb.Host.dll"
test_host="$fixture/managed/bin/Smb.Server.Tests/release/Smb.Server.Tests.dll"

python3 - "$fixture" "$upstream" "$repo" "$mode" <<'PY'
import json
from pathlib import Path
import sys

fixture, upstream, repo = map(Path, sys.argv[1:4])
mode = sys.argv[4]
reference = repo / "tests/Smb.Server.Tests/Reference"
registration_test = "share_registration_test.go"
if mode == "--share-registration-only":
    replacements = {str(upstream / "smb/server" / registration_test): str(reference / registration_test)}
    (fixture / "go-native.json").write_text(json.dumps({"Replace": replacements}))
    sys.exit()

locking_test = "locking_workflows_test.go"
replacements = {str(upstream / "smb/server" / locking_test): str(reference / locking_test)}
(fixture / "go-locking.json").write_text(json.dumps({"Replace": replacements}))


if not mode:
    for name in ("change_notify_test.go", "directory_pages_test.go", "create_dispositions_test.go", "append_open_test.go",
                 "rename_open_test.go", "rename_delete_sharing_test.go", "file_compounds_test.go",
                 "query_info_handles_test.go", "tree_replies_test.go", "set_info_end_of_file_test.go",
                 "file_metadata_ioctl_test.go", "srvsvc_exchanges_test.go", "compound_credits_test.go", "backend_status_test.go",
                 registration_test, "close_errors_test.go", "directory_names_linux_test.go", "codec_buffers_test.go",
                 "negotiation_limits_test.go"):
        replacements[str(upstream / "smb/server" / name)] = str(reference / name)
    (fixture / "go-native.json").write_text(json.dumps({"Replace": replacements}))


def source(name):
    return (upstream / "smb/server" / name).read_text()


def overlay(name, data):
    modified = fixture / name
    modified.write_text(data)
    replacements[str(upstream / "smb/server" / name)] = str(modified)


def replace_block(data, start, end, replacement):
    begin = data.index(start)
    finish = data.index(end, begin)
    return data[:begin] + replacement + data[finish:]


data = source("e2e_test.go").replace('"net"', '"net"\n "os"\n "path/filepath"')
data = replace_block(data, "func newPipeConns", "func discardLogger", '''func newPipeConns() (client, server net.Conn) {
    conn, err := net.Dial("tcp", os.Getenv("SMB_FIXTURE_ENDPOINT"))
    if err != nil { panic(err) }
    if err := conn.SetDeadline(time.Now().Add(10*time.Second)); err != nil { panic(err) }
    return conn, nil
}
func serveOn(srv *Server, c net.Conn) context.CancelFunc { return func() {} }
''')
data = data.replace(
    '_, _ = backend.Open(context.Background(), vfs.OpenOptions{Path: "new.txt", Disposition: vfs.DispositionCreate})',
    '_ = os.WriteFile(filepath.Join(os.Getenv("SMB_FIXTURE_ROOT"), "new.txt"), []byte("new"), 0600)',
)
# The upstream single-range test is unchanged on Go. The managed replay uses the
# standard body layout and the fail-immediate contention status.
data = data.replace('if rh.Status != wire.StatusLockConflict {', 'if rh.Status != 0xc0000055 {')
data = data.replace('var body [48]byte\n\tbinary.LittleEndian.PutUint16(body[0:2], 48) // StructureSize',
                    'var body [24]byte\n\tbinary.LittleEndian.PutUint16(body[0:2], 48) // StructureSize')
data = data.replace('// One SMB2_LOCK_ELEMENT at body offset 48.', '// One SMB2_LOCK_ELEMENT at body offset 24.')
overlay("e2e_test.go", data)
if mode == "--locking-only":
    (fixture / "overlay.json").write_text(json.dumps({"Replace": replacements}))
    sys.exit()

kerberos_test = "kerberos_acceptor_test.go"
replacements[str(upstream / "smb/kerberos" / kerberos_test)] = str(reference / kerberos_test)

data = source("integration_test.go").replace('"context"', '"os"')
for name in ("auth", "ntlmssp", "vfs"):
    data = data.replace(f'"github.com/sonroyaalmerol/go-smb-server/smb/{name}"', "")
data = replace_block(data, "func startNTLMServerOpt", "func TestIntegration_ReferenceClient", '''func startNTLMServerOpt(t *testing.T, srvOpts ...Option) (addr string, backend *memBackend, stop func()) {
    t.Helper()
    if len(srvOpts) != 0 {
        return os.Getenv("SMB_FIXTURE_ENCRYPTED"), nil, func() {}
    }
    return os.Getenv("SMB_FIXTURE_PLAIN"), nil, func() {}
}
''')
overlay("integration_test.go", data)

data = source("kerberos_e2e_test.go").replace('"encoding/binary"', '"encoding/binary"\n "os"\n "net"')
for name in ("kerberos", "vfs"):
    data = data.replace(f'"github.com/sonroyaalmerol/go-smb-server/smb/{name}"', "")
data = replace_block(data, "func newKerbTestServer", "func signedTreeConnect", '''func TestWriteSmbHostFixtureKeytab(t *testing.T) {
    kt := newKerbTestKeytab(t)
    f, err := os.OpenFile(os.Getenv("SMB_FIXTURE_KEYTAB"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
    if err != nil { t.Fatal(err) }
    defer f.Close()
    if _, err := kt.Write(f); err != nil { t.Fatal(err) }
}
func remoteKerbServer(t *testing.T) net.Conn {
    conn, err := net.Dial("tcp", os.Getenv("SMB_FIXTURE_ENDPOINT"))
    if err != nil { t.Fatal(err) }
    if err := conn.SetDeadline(time.Now().Add(10*time.Second)); err != nil { t.Fatal(err) }
    return conn
}
''')
data = data.replace("client, srvConn := newPipeConns()", "client := remoteKerbServer(t)")
data = data.replace("defer serveOn(newKerbTestServer(t, newMemBackend(), kt), srvConn)()", "")
data = data.replace("kt := newKerbTestKeytab(t)\n\tclient := remoteKerbServer(t)", "client := remoteKerbServer(t)")
overlay("kerberos_e2e_test.go", data)
(fixture / "overlay.json").write_text(json.dumps({"Replace": replacements}))
PY

start_host() {
    local log="$fixture/$1.log"
    shift
    : > "$log"
    dotnet "$@" >> "$log" 2>&1 &
    local child=$!
    children+=("$child")
    for ((attempt=0; attempt<100; attempt++)); do
        endpoint=$(sed -n 's/^SMB server listening on //p' "$log" | head -n1)
        if [[ -n $endpoint ]]; then
            return
        fi
        if ! kill -0 "$child" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    cat "$log" >&2
    return 1
}

cd "$upstream"
export GOTOOLCHAIN=go1.26.0
go_test() {
    local selection=$1
    shift
    local -a names
    IFS='|' read -r -a names <<< "$selection"
    go test -count=1 -timeout=30s -v -overlay "${SMB_FIXTURE_OVERLAY:-$fixture/overlay.json}" -run "^($selection)$" "$@" ./smb/server |
        tee "$fixture/go-test.log"
    local name
    for name in "${names[@]}"; do
        if ! grep -Fq -- "--- PASS: $name (" "$fixture/go-test.log"; then
            echo "The selected Go test did not pass: $name" >&2
            return 1
        fi
    done
}

compare_locking() {
    echo "Running the locking workflow against the pinned Go server."
    SMB_FIXTURE_SERVER=pinned SMB_FIXTURE_OVERLAY="$fixture/go-locking.json" go_test TestPortLockingWorkflows
    echo "Replaying the locking workflow against the managed server."
    start_host locking "$test_host" --serve-go-fixture "$fixture/locking"
    SMB_FIXTURE_SERVER=managed SMB_FIXTURE_ENDPOINT="$endpoint" go_test TestPortLockingWorkflows
}

compare_share_registration_order() {
    local test=TestPortShareRegistrationOrder
    local native="$fixture/go-native.json"
    local -a roots=()
    local name root marker=0
    echo "Verifying ordered disk share registrations against the pinned Go server."
    SMB_FIXTURE_OVERLAY="$native" SMB_SHARE_REGISTRATION_FORWARD= SMB_SHARE_REGISTRATION_REVERSED= go_test "$test"
    for name in zeta docs Docs alpha Docs docs; do
        root="$fixture/share-order-$marker"
        mkdir "$root"
        printf '%s' "$marker" > "$root/marker"
        roots+=("$name" "$root")
        marker=$((marker + 1))
    done
    # Three name/root pairs per batch, with the order inside each batch preserved.
    start_host share-order-forward "$test_host" --serve-go-share-roots "${roots[@]}"
    local forward=$endpoint
    start_host share-order-reversed "$test_host" --serve-go-share-roots "${roots[@]:6}" "${roots[@]:0:6}"
    echo "Replaying ordered disk share registrations against the managed server."
    SMB_FIXTURE_OVERLAY="$native" SMB_SHARE_REGISTRATION_FORWARD="$forward" SMB_SHARE_REGISTRATION_REVERSED="$endpoint" go_test "$test"
}

compare_unicode_share_mounts() {
    local test=TestPortUnicodeDiskShareMount
    local native="$fixture/go-native.json"
    local -a names=('Café-漢' 'Café-漢😀' 'Café-漢��')
    local -a endpoints=()
    local i root
    echo "Checking Unicode disk share mounts against the pinned Go server."
    SMB_FIXTURE_OVERLAY="$native" SMB_UNICODE_SHARE_BMP= SMB_UNICODE_SHARE_SUPPLEMENTARY= SMB_UNICODE_SHARE_REPLACEMENT= go_test "$test"
    for i in "${!names[@]}"; do
        root="$fixture/unicode-share-$i"
        mkdir "$root"
        printf '%s' "$i" > "$root/marker"
        SMB_PASSWORD=secret start_host "unicode-share-$i" "$host" ntlm-auth --addr 127.0.0.1:0 --dir "$root" \
            --share "${names[i]}" --domain WORKGROUP --user alice --dialect 0302 --require-signing
        endpoints+=("$endpoint")
    done
    echo "Replaying Unicode disk share mounts against the managed host."
    SMB_FIXTURE_OVERLAY="$native" SMB_UNICODE_SHARE_BMP="${endpoints[0]}" \
        SMB_UNICODE_SHARE_SUPPLEMENTARY="${endpoints[1]}" SMB_UNICODE_SHARE_REPLACEMENT="${endpoints[2]}" go_test "$test"
}

if [[ $mode == --share-registration-only ]]; then
    compare_share_registration_order
    compare_unicode_share_mounts
    exit
fi

if [[ $mode == --locking-only ]]; then
    compare_locking
    exit
fi

SMB_FIXTURE_OVERLAY="$fixture/go-native.json" go_test TestPortCodecBuffers
grep '^codec-' "$fixture/go-test.log" > "$fixture/codec-buffers.tsv"
diff -u "$repo/tests/Smb.Server.Tests/Reference/codec-buffers.tsv" "$fixture/codec-buffers.tsv"

echo "Verifying configured dialect ceilings and initial credit grants against the pinned Go server."
SMB_FIXTURE_OVERLAY="$fixture/go-native.json" go_test TestPortNegotiationLimits

disk_cases='TestPortDirectoryPages|TestPortQueryInfoOpenHandles|TestPortCreateDispositions|TestPortAppendOpen|TestPortRenameOpenFile|TestPortRenameDeleteSharing|TestPortTreeReplies|TestPortDeletePendingTreeTeardown|TestPortNamedPipeTimestamps|TestPortSetInfoEndOfFileDisk|TestPortFileMetadataIoctl|TestPortSrvsvcExchanges|TestPortCompoundCredits'
if [[ $(uname -s) == Linux ]]; then
    disk_cases+='|TestPortLinuxDiskDirectoryNames'
fi
echo "Verifying disk and in-memory file operations against the pinned Go server."
SMB_FIXTURE_SERVER=pinned SMB_FIXTURE_ENDPOINT= SMB_FIXTURE_ROOT= SMB_FIXTURE_OVERLAY="$fixture/go-native.json" \
    go_test "$disk_cases|TestPortSetInfoEndOfFileMemory|TestPortNotifyDirectoryChanges|TestPortWrappedBackendStatus|TestPortBackendDirectoryNames|TestPortBackendWriteAndFlush|TestPortPipeTransceiveLimits|TestPortCreateStatFailure|TestPortBackendCloseErrors|TestPortNonrecursiveDirectoryRemove|TestPortShareRegistration"

mkdir "$fixture/nonrecursive"
start_host nonrecursive "$test_host" --serve-go-nonrecursive-remove "$fixture/nonrecursive"
SMB_FIXTURE_ENDPOINT="$endpoint" go_test TestPortNonrecursiveDirectoryRemove

start_host close-errors "$test_host" --serve-go-close-errors
SMB_FIXTURE_ENDPOINT="$endpoint" go_test "TestPortCreateStatFailure|TestPortBackendCloseErrors"

start_host backend-errors "$test_host" --serve-go-backend-errors
SMB_FIXTURE_ENDPOINT="$endpoint" SMB_FIXTURE_SERVER=managed go_test 'TestPortWrappedBackendStatus|TestPortBackendDirectoryNames|TestPortBackendWriteAndFlush|TestPortPipeTransceiveLimits'

# The numbered roots keep even canonically equivalent share names on distinct directories.
share_names=('docs' 'Docs' 'docs' 'Café' $'Cafe\u0301' 'ipc$' 'IPC$')
share_args=()
for i in "${!share_names[@]}"; do
    root="$fixture/mount-$i"
    mkdir "$root"
    printf '%s' "$i" > "$root/marker"
    share_args+=("${share_names[i]}" "$root")
done
start_host registration "$test_host" --serve-go-share-roots "${share_args[@]}"
SMB_FIXTURE_ENDPOINT="$endpoint" go_test TestPortShareRegistration
compare_share_registration_order
compare_unicode_share_mounts

start_host raw "$test_host" --serve-go-fixture "$fixture/raw"
export SMB_FIXTURE_ENDPOINT="$endpoint" SMB_FIXTURE_ROOT="$fixture/raw"
for name in Negotiate FullConversation QueryDirectory QueryInfoAndDeleteOnClose LockConflict ChangeNotify; do
    find "$fixture/raw" -mindepth 1 -maxdepth 1 -type f -delete
    case "$name" in
        FullConversation) touch "$fixture/raw/test.txt" ;;
        QueryDirectory) touch "$fixture/raw/a.txt" "$fixture/raw/b.txt" ;;
        QueryInfoAndDeleteOnClose) touch "$fixture/raw/qinfo.txt" ;;
        LockConflict) touch "$fixture/raw/locktest.txt" ;;
        ChangeNotify) touch "$fixture/raw/existing.txt" ;;
    esac
    go_test "TestEndToEnd_${name}"
done

compare_locking
SMB_COMPOUND_TEST_HOST="$test_host" go_test 'TestPortSuccessfulFileCompounds|TestPortSignedFileSystemControls|TestPortLocalChangeNotifications|TestPortStandaloneInformation|TestPortDirectoryQueries'

echo "Verifying standard CHANGE_NOTIFY responses and filters against the managed server."
dotnet "$test_host" --check-change-notifications
SMB_FIXTURE_SERVER=managed go_test "$disk_cases"
unset SMB_FIXTURE_ROOT

echo "Replaying FILE_OPEN_IF cases with a fresh in-memory share for each test."
for name in FullConversation QueryInfoAndDeleteOnClose LockConflict; do
    start_host "memory-$name" "$test_host" --serve-go-memory-fixture
    SMB_FIXTURE_ENDPOINT="$endpoint" go_test "TestEndToEnd_${name}"
done

start_host memory-eof "$test_host" --serve-go-memory-fixture
SMB_FIXTURE_ENDPOINT="$endpoint" go_test TestPortSetInfoEndOfFileMemory

SMB_PASSWORD=secret start_host plain "$host" ntlm-auth --addr 127.0.0.1:0 --dir "$fixture/plain" --domain TEST --user alice
export SMB_FIXTURE_PLAIN="$endpoint"
SMB_PASSWORD=secret start_host encrypted "$host" encrypted --addr 127.0.0.1:0 --dir "$fixture/encrypted" --domain TEST --user alice
export SMB_FIXTURE_ENCRYPTED="$endpoint"
go_test 'TestIntegration_ReferenceClient|TestIntegration_Encrypted' -tags integration

export SMB_FIXTURE_KEYTAB="$fixture/service.keytab"
go_test TestWriteSmbHostFixtureKeytab
start_host kerberos "$host" kerberos-auth --addr 127.0.0.1:0 --dir "$fixture/kerberos" --keytab "$SMB_FIXTURE_KEYTAB"
export SMB_FIXTURE_ENDPOINT="$endpoint"
go_test 'TestKerberosE2E_SessionSetupAndSigning|TestKerberosE2E_RejectsBadToken'

SMB_KERBEROS_TEST_HOST="$test_host" go test -count=1 -timeout=30s -v -overlay "$fixture/overlay.json" \
    ./smb/kerberos | tee "$fixture/go-kerberos.log"
if ! grep -Fq -- '--- PASS: TestPortKerberosAcceptor (' "$fixture/go-kerberos.log"; then
    echo "The Go Kerberos acceptor comparison did not pass." >&2
    exit 1
fi
