#!/usr/bin/env python3
"""Record or verify authenticated SMB workflows from pinned Go and packaged .NET clients."""

import argparse
import asyncio
from collections import Counter
from contextlib import contextmanager
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile


CLIENT = "github.com/hirochachacha/go-smb2@v1.1.0"
SERVER = "github.com/sonroyaalmerol/go-smb-server@v0.2.1-0.20260715123731-d07dc723a292"
CLIENT_REVISION = "82da9adcf15307deb147fbe4a0732d0e0b657e2c"
SERVER_REVISION = "d07dc723a2926177b4bc20c806d95cb2c3b1c70a"
# Module ZIP bytes for these revisions are pinned in docs/upstream-baseline.md.
CLIENT_ZIP_SHA256 = "ba6e7a391cc5dfea104dae7b3730c6333671f230853d5e0778972b9de1511f0b"
SERVER_ZIP_SHA256 = "fd3844ffb7b65c92490017a23fb6aa6cafe4f1fd3e83e22ce5c2ab6af208bbf0"
FIXTURE = Path(__file__).resolve().parent
REPO = FIXTURE.parents[2]
PACKAGES = ["Kerberos", "Smb.Authentication", "Smb.Cryptography", "Smb.Transport", "Smb.Wire", "Smb.Client"]
DIALECTS = ("0202", "0210", "0300", "0302", "0311")
AUDITED_DIALECTS = ("0202", "0210", "0311")
POLICIES = ("ordinary", "client-signing", "server-signing", "encryption")
STAGES = ("dial", "mount", "create", "write", "seek", "read", "close", "delete", "unmount", "logoff", "complete")
PAYLOAD = b"Hello world!"
READBACK = f"{len(PAYLOAD)}:{hashlib.sha256(PAYLOAD).hexdigest()}"
ALPINE = "docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"
SAMBA_PACKAGE = "4.22.10-r0"
PINNED_REVISIONS = {"go_client": CLIENT_REVISION, "go_server": SERVER_REVISION,
                    "samba_image": ALPINE, "samba_packages": SAMBA_PACKAGE}

BASELINE_REVISION = "47257f2"
# Each pair is Go client / packaged .NET client.
BASELINE = """\
# policy         dialect  Go host        managed host   Samba
ordinary         0202     tree/setup     tree/setup     pass/pass
ordinary         0210     tree/setup     tree/setup     pass/pass
ordinary         0300     logoff/logoff  pass/pass      pass/pass
ordinary         0302     logoff/logoff  pass/pass      pass/pass
ordinary         0311     tree/setup     tree/setup     pass/pass
client-signing   0202     tree/setup     tree/setup     pass/pass
client-signing   0210     tree/setup     tree/setup     pass/pass
client-signing   0300     logoff/logoff  pass/pass      pass/pass
client-signing   0302     logoff/logoff  pass/pass      pass/pass
client-signing   0311     tree/setup     tree/setup     pass/pass
server-signing   0202     -              tree/setup     pass/pass
server-signing   0210     -              tree/setup     pass/pass
server-signing   0300     -              pass/pass      pass/pass
server-signing   0302     -              pass/pass      pass/pass
server-signing   0311     -              tree/setup     pass/pass
encryption       0300     pass/pass      pass/pass      pass/pass
encryption       0302     pass/pass      pass/pass      pass/pass
encryption       0311     eof/setup      eof/setup      pass/pass
"""
IDENTITY = ("host", "client", "dialect", "policy")
UNVERIFIED = "invalid response error: unverified packet returned"
FAILURES = {
    "setup": {"stage": "dial", "error": UNVERIFIED},
    "tree": {"stage": "mount", "error": UNVERIFIED},
    "eof": {"stage": "mount", "error": "connection error: EOF"},
    "logoff": {"stage": "logoff", "error": UNVERIFIED},
}


def baseline_cases():
    for line in BASELINE.splitlines():
        if line.startswith("#"):
            continue
        policy, dialect, *pairs = line.split()
        for host, pair in zip(("go", "managed", "samba"), pairs, strict=True):
            if pair == "-":
                continue
            for client, outcome in zip(("go", "managed"), pair.split("/"), strict=True):
                yield (host, client, dialect, policy), outcome


def expected_wire(host, client, dialect, policy, outcome, *, legacy_managed=False):
    encrypted = policy == "encryption"
    client_mode = "0002" if policy == "client-signing" else "0001"
    server_mode = "0003" if policy == "server-signing" else "0001"
    session_flags = "0004" if encrypted else "0000"
    capabilities = 0x04
    if host == "samba":
        capabilities = 0x01 if dialect == "0202" else 0x07
    # The pinned Go host also sets the legacy encryption capability at SMB 3.1.1.
    if encrypted and (dialect != "0311" or host == "go" or (host == "managed" and legacy_managed)):
        capabilities |= 0x40
    cipher = " cipher=0x0001" if encrypted and dialect == "0311" else ""
    challenge_flags = "e28a8215" if host == "samba" else "62888235"
    authenticate_flags = "e2888215" if host == "samba" else "62888215"

    wire = Counter({
        ("request", f"NEGOTIATE signed=False offers=0x{dialect} security=0x{client_mode}"): 1,
        ("response", f"NEGOTIATE signed=False status=0x00000000 dialect=0x{dialect} "
                     f"security=0x{server_mode} caps=0x{capabilities:08x}{cipher}"): 1,
        ("request", "SESSION_SETUP signed=False token=NTLMSSP-1 ntlm-flags=0xe2888215"): 1,
        ("response", "SESSION_SETUP signed=False status=0xc0000016 token=NTLMSSP-2 "
                     f"ntlm-flags=0x{challenge_flags}"): 1,
        ("request", f"SESSION_SETUP signed=False token=NTLMSSP-3 ntlm-flags=0x{authenticate_flags}"): 1,
        ("response", f"SESSION_SETUP signed=True status=0x00000000 session_flags=0x{session_flags}"): 1,
    })
    if outcome == "tree":
        wire["request", "TREE_CONNECT signed=True"] = 1
        wire["response", "TREE_CONNECT signed=True status=0xc0000022"] = 1
    if outcome == "eof":
        wire["request", "ENCRYPTED_TRANSFORM"] = 1
    if outcome in ("pass", "logoff"):
        commands = {"TREE_CONNECT": 1, "CREATE": 2, "WRITE": 1, "READ": 2, "CLOSE": 2,
                    "SET_INFO": 1, "TREE_DISCONNECT": 1, "LOGOFF": 1}
        if client == "managed":
            commands["QUERY_INFO"] = 1
        if encrypted:
            transforms = sum(commands.values())
            wire["request", "ENCRYPTED_TRANSFORM"] = transforms
            wire["response", "ENCRYPTED_TRANSFORM"] = transforms
            if host == "go":
                wire["response", "ENCRYPTED_TRANSFORM"] -= 1
                wire["response", "LOGOFF signed=False status=0x00000000"] = 1
        else:
            for command, count in commands.items():
                wire["request", f"{command} signed=True"] = count
                wire["response", f"{command} signed=True status=0x00000000"] = count
            wire["response", "READ signed=True status=0x00000000"] = 1
            wire["response", "READ signed=True status=0xc0000011"] = 1
    return wire


def wire_counts(entries):
    counts = Counter()
    if not isinstance(entries, list):
        raise ValueError("expected a list of wire entries")
    for entry in entries:
        if (not isinstance(entry, list) or len(entry) != 3 or entry[0] not in ("request", "response") or
                not isinstance(entry[1], str) or type(entry[2]) is not int or entry[2] <= 0):
            raise ValueError(f"invalid wire entry {entry!r}")
        direction, description, count = entry
        if (direction, description) in counts:
            raise ValueError(f"duplicate wire entry {direction} {description}")
        counts[direction, description] = count
    return counts


def expected_handshake_protection(host, dialect, policy, outcome, *, legacy_managed=False):
    dialect_signature = ["SMB 3.1.1 AES-CMAC" if dialect == "0311" else "HMAC-SHA256"]
    if host == "go" or (host == "managed" and legacy_managed):
        server_signature = ["SMB 3.0 AES-CMAC"]
    else:
        server_signature = dialect_signature
    protection = {"final_setup_signatures": server_signature}
    if policy == "encryption" and outcome in ("eof", "pass"):
        protection["tree_request_ccm_keys"] = ["SMB 3.1.1"]
        if outcome == "pass":
            protection["tree_response_ccm_keys"] = ["SMB 3.1.1"]
    elif outcome in ("tree", "pass"):
        protection.update(tree_request_signatures=dialect_signature, tree_response_signatures=server_signature)
    return protection


def verify_matrix(report, *, legacy_managed=False):
    if not isinstance(report, dict) or not isinstance(report.get("cases"), list):
        raise ValueError("expected a matrix report with a cases list")
    transport = report.get("managed_transport", "owned")
    if transport not in ("owned", "supplied-stream"):
        raise ValueError(f"unknown managed transport {transport!r}")
    expected = {identity: "pass" if identity[0] == "managed" and not legacy_managed else outcome
                for identity, outcome in baseline_cases()
                if transport == "owned" or identity[1] == "managed"}
    baseline = f"{BASELINE_REVISION} baseline" if legacy_managed else "managed expectations and pinned host baselines"
    differences = []

    def compare(label, wanted, observed):
        if wanted != observed:
            differences.append(f"{label}: expected {wanted!r}, observed {observed!r}")

    revisions = report.get("revisions")
    if not isinstance(revisions, dict):
        raise ValueError("expected matrix revision metadata")
    for key, revision in PINNED_REVISIONS.items():
        compare(f"revisions.{key}", revision, revisions.get(key))
    compare("payload_sha256", READBACK.split(":")[1], report.get("payload_sha256"))

    seen = set()
    for index, case in enumerate(report["cases"], 1):
        if not isinstance(case, dict) or any(not isinstance(case.get(key), str) for key in IDENTITY):
            differences.append(f"case {index}: expected string fields {', '.join(IDENTITY)}")
            continue
        identity = tuple(case[key] for key in IDENTITY)
        label = "/".join(identity)
        if identity in seen:
            differences.append(f"{label}: duplicate case")
            continue
        seen.add(identity)
        if identity not in expected:
            differences.append(f"{label}: unexpected case")
            continue

        outcome = expected[identity]
        failure = None if outcome == "pass" else FAILURES[outcome]
        stop = failure["stage"] if failure else "complete"
        compare(f"{label} completed", list(STAGES[:STAGES.index(stop)]), case.get("completed"))
        compare(f"{label} failure", failure, case.get("failure", "<missing>"))
        readback = READBACK if outcome in ("pass", "logoff") else None
        compare(f"{label} readback", readback, case.get("readback", "<missing>"))
        compare(f"{label} share residue", [], case.get("share_residue"))
        try:
            observed_wire = wire_counts(case.get("wire"))
        except ValueError as error:
            differences.append(f"{label} wire: {error}")
            continue
        wanted_wire = expected_wire(*identity, outcome, legacy_managed=legacy_managed)
        for direction, description in sorted(wanted_wire.keys() | observed_wire.keys()):
            key = direction, description
            compare(f"{label} wire {direction} {description}", wanted_wire[key], observed_wire[key])
        if report.get("handshake_audit") and case["dialect"] in AUDITED_DIALECTS:
            audit = case.get("handshake_audit")
            if not isinstance(audit, dict):
                differences.append(f"{label}: missing handshake audit")
                continue
            if "error" in audit:
                differences.append(f"{label} handshake audit: {audit['error']}")
                continue
            wanted = expected_handshake_protection(case["host"], case["dialect"], case["policy"], outcome,
                                                    legacy_managed=legacy_managed)
            observed = {key: value for key, value in audit.items() if key.endswith(("_signatures", "_ccm_keys"))}
            compare(f"{label} handshake protection", wanted, observed)

    for identity in sorted(expected.keys() - seen):
        differences.append(f"{'/'.join(identity)}: missing case")
    if differences:
        print(f"Matrix differs from the {baseline} ({len(differences)} differences).",
              file=sys.stderr)
        for difference in differences:
            print(f"  {difference}", file=sys.stderr)
        return 1

    outcomes = Counter(expected.values())
    print(f"All {len(expected)} cases match the {baseline}. "
          f"{outcomes['pass']} completed through logoff. Reproduced {outcomes['setup']} expected failures at "
          f"session setup and {outcomes['logoff']} at logoff. "
          f"Tree connect stopped with signature errors ({outcomes['tree']}) or EOF ({outcomes['eof']}).")
    if report.get("handshake_audit"):
        count = sum(dialect in AUDITED_DIALECTS for _, _, dialect, _ in expected)
        print(f"All {count} audited cases match the expected signature and encryption calculations.")
    return 0


def go_env(version):
    return dict(os.environ, GOTOOLCHAIN=version, GOFLAGS="", GOWORK="off")


def download(module, revision, zip_sha256, env, scratch):
    result = subprocess.check_output(["go", "mod", "download", "-json", module],
                                     cwd=scratch, env=env, text=True, timeout=60)
    source = json.loads(result)
    origin = source.get("Origin") or {}
    if "Hash" in origin and origin["Hash"] != revision:
        raise RuntimeError(f"Could not verify source revision for {module}")
    archive = Path(source["Zip"]).read_bytes()
    if hashlib.sha256(archive).hexdigest() != zip_sha256:
        raise RuntimeError(f"Module ZIP SHA-256 mismatch for {module}")
    with zipfile.ZipFile(io.BytesIO(archive)) as verified_source:
        verified_source.extractall(scratch)
    return scratch / module


def run(command, **options):
    subprocess.run(command, check=True, timeout=120, **options)


@contextmanager
def listen(command, log):
    with log.open("w") as stream, subprocess.Popen(command, stdout=stream, stderr=stream) as process:
        try:
            deadline = time.monotonic() + 15
            while process.poll() is None and time.monotonic() < deadline:
                port = re.search(r"server listening.*127\.0\.0\.1:(\d+)", log.read_text())
                if port:
                    yield port[1]
                    return
                time.sleep(0.05)
            raise RuntimeError("Loopback server failed to start")
        except Exception as error:
            raise RuntimeError(f"{error}\nServer log:\n{log.read_text()}") from error
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def build_consumer(scratch, repo, program=FIXTURE / "ClientExample.cs.txt"):
    feed = scratch / "feed"
    for package in PACKAGES:
        run(["dotnet", "pack", str(repo / "src" / package), "-c", "Release", "-o", str(feed),
             "-p:PackageVersion=1.0.0-example", "-p:RestoreLockedMode=true"])

    consumer = scratch / "consumer"
    consumer.mkdir()
    (consumer / "Example.csproj").write_text("""
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Smb.Client" Version="1.0.0-example" />
  </ItemGroup>
</Project>
""".lstrip())
    shutil.copyfile(program, consumer / "Program.cs")
    run(["dotnet", "restore", "--source", str(feed), "--packages", str(scratch / "nuget-cache")],
        cwd=consumer)
    run(["dotnet", "build", "-c", "Release", "--no-restore"], cwd=consumer)
    return consumer / "bin" / "Release" / "net10.0" / "Example.dll"


def run_default(scratch, clients, hosts):
    for host, command in hosts.items():
        option = "-" if host == "go" else "--"
        logoff = UNVERIFIED if host == "go" else ""
        for client, client_command in clients.items():
            root = Path(tempfile.mkdtemp(dir=scratch))
            flags = [option + "addr", "127.0.0.1:0", option + "dir", str(root)]
            with listen(command + flags, root.with_suffix(".log")) as port:
                result = subprocess.run(client_command + [port], text=True, capture_output=True, timeout=20)
                if (result.returncode or result.stdout != "Hello world!\n" or any(root.iterdir()) or
                        result.stderr.strip() != logoff):
                    raise RuntimeError(f"{client} on {host}: {result}, share contents {list(root.iterdir())}")
                print(f"{client} on {host}: Hello world!, empty share, logoff {logoff or 'succeeded'}",
                      flush=True)


@contextmanager
def samba(fixture, policy, log, *, shares=None, startup_timeout=60):
    fixture.mkdir()
    signing = "mandatory" if policy == "server-signing" else "auto"
    encryption = "required" if policy == "encryption" else "off"
    if shares is None:
        shares = """[share]
    path = /fixture/share
    read only = no
    guest ok = no
    valid users = alice
"""
    (fixture / "smb.conf").write_text(f"""[global]
    server role = standalone server
    netbios name = FILESRV
    workgroup = WORKGROUP
    map to guest = never
    server min protocol = SMB2_02
    server max protocol = SMB3_11
    server signing = {signing}
    server smb encrypt = {encryption}
    server smb3 encryption algorithms = AES-128-CCM
{shares}""")
    start = f"""
apk add --no-cache samba-server={SAMBA_PACKAGE} samba-common-tools={SAMBA_PACKAGE}
smbd --version
adduser -D alice
printf '%s\n' secret secret | smbpasswd -c /fixture/smb.conf -s -a alice
exec smbd -s /fixture/smb.conf --foreground --no-process-group --debug-stdout
"""
    container = subprocess.check_output(
        ["podman", "run", "-d", "-p", "127.0.0.1::445",
         "-v", f"{fixture}:/fixture:Z", ALPINE, "sh", "-ec", start], text=True, timeout=60).strip()
    try:
        binding = subprocess.check_output(
            ["podman", "port", container, "445/tcp"], text=True, timeout=10).strip()
        port = int(binding.removeprefix("127.0.0.1:"))
        probe = runpy.run_path(str(REPO / "tests/Smb.Server.Tests/compare-native-negotiate.py"))
        request = probe["negotiate_request"](probe["ALL_OFFERS"], 1)
        deadline = time.monotonic() + startup_timeout
        while (time.monotonic() < deadline and
               version(["podman", "inspect", "--format", "{{.State.Running}}", container]) == "true"):
            try:
                response = probe["read_reply"](port, request)
            except (OSError, RuntimeError):
                time.sleep(0.1)
                continue
            if response.startswith(probe["SMB2"]) and response[8:14] == bytes(6):
                yield port
                return
            raise RuntimeError(f"Samba readiness NEGOTIATE failed. See {log}")
        raise RuntimeError(f"Samba failed to start. See {log}")
    finally:
        with log.open("w") as stream:
            subprocess.run(["podman", "logs", container], stdout=stream, stderr=subprocess.STDOUT, timeout=10)
        subprocess.run(["podman", "rm", "--force", "--ignore", container], capture_output=True, timeout=15)


async def trace_client(command, target, arguments, proxy, stdin=None):
    observed = asyncio.get_running_loop().create_future()

    async def observe_connection(reader, writer):
        try:
            observed.set_result(await proxy(reader, writer, "127.0.0.1", int(target)))
        except Exception as error:
            observed.set_exception(error)

    async with await asyncio.start_server(observe_connection, "127.0.0.1", 0) as relay:
        port = str(relay.sockets[0].getsockname()[1])
        result = await asyncio.to_thread(
            subprocess.run, [*command, port, *arguments], input=stdin, text=True, capture_output=True, timeout=20)
        wire = await asyncio.wait_for(observed, timeout=5)
    return result, wire


async def check_custom_account(host, client, program, port, account, root, proxy):
    user = account["username"]
    arguments = ["custom-auth", account["domain"], user]
    label = f"{client} client on {host} host as {user}"
    result, wire = await trace_client(program, port, arguments, proxy, account["password"])
    setup = "SESSION_SETUP signed=True status=0x00000000 session_flags=0x0000"
    logoff = UNVERIFIED if host == "go" else ""
    if (result.returncode or result.stdout != "Hello world!\n" or result.stderr.strip() != logoff or
            wire["response", setup] != 1 or any(root.iterdir())):
        raise RuntimeError(f"{label}: {result}, share {list(root.iterdir())}, wire {wire}")
    print(f"{label}: readback matched, empty share, logoff {logoff or 'succeeded'}", flush=True)

    result, wire = await trace_client(program, port, arguments, proxy, account["password"] + "-incorrect")
    rejection = "SESSION_SETUP signed=False status=0xc000006d"
    tree_requested = any(direction == "request" and event.startswith("TREE_CONNECT ") for direction, event in wire)
    if (result.returncode != 1 or result.stdout or wire["response", rejection] != 1 or
            tree_requested or any(root.iterdir())):
        raise RuntimeError(f"{label} with wrong password: {result}, share {list(root.iterdir())}, wire {wire}")
    print(f"{label}: wrong password rejected at SESSION_SETUP (0xc000006d), empty share", flush=True)


def run_custom_auth(scratch, clients, hosts, users_file):
    proxy = runpy.run_path(str(REPO / "docs/interop/Linux/observe.py"))["proxy"]
    accounts = json.loads(users_file.read_text())
    accounts.append({**accounts[0], "username": "ıpek"})
    users_file = scratch / "custom-auth-users.json"
    users_file.write_text(json.dumps(accounts), encoding="utf-8")
    for host, command in hosts.items():
        root = scratch / f"custom-auth-{host}"
        root.mkdir()
        with listen([*command, "-addr", "127.0.0.1:0", "-dir", str(root), "-users", str(users_file)],
                    scratch / f"{host}.log") as port:
            for account in accounts:
                for client, program in clients.items():
                    asyncio.run(check_custom_account(host, client, program, port, account, root, proxy))


def run_share_list(scratch, clients):
    for count in (3, 180):
        names = [f"共有-📄-{i}" for i in range(count)]
        shares = "".join(
            f"[{name}]\n    path = /fixture\n    read only = yes\n"
            "    valid users = alice\n    comment = Shared archive for the test fixture\n"
            for name in names)
        fixture = scratch / f"samba-{count}"
        expected = sorted([*names, "IPC$"])
        listings = {}
        with samba(fixture, "ordinary", scratch / f"samba-{count}.log", shares=shares) as port:
            for client, command in clients.items():
                listing = json.loads(subprocess.check_output(
                    [*command, str(port), "list-shares"], text=True, timeout=30))
                if sorted(listing) != expected:
                    raise RuntimeError(f"{client}: unexpected share names: {listing!r}")
                listings[client] = listing
        if listings["go"] != listings["managed"]:
            raise RuntimeError(f"Share order differs for {count} configured shares")
        print(f"Go and .NET returned the same {len(expected)} share names in order", flush=True)


def run_multi_share(scratch, clients, hosts):
    shares = {"docs": "documents", "media": "media", "scratch": "scratch"}
    for host, command in hosts.items():
        for client, client_command in clients.items():
            fixture = scratch / f"{host}-{client}-shares"
            fixture.mkdir()
            flags = ["-addr", "127.0.0.1:0"]
            for flag, share in shares.items():
                root = fixture / share
                root.mkdir()
                (root / "seed.txt").write_bytes(share.encode())
                flags.extend(["-" + flag, str(root)])
            with listen(command + flags, fixture / "server.log") as port:
                run(client_command + [port, "multi-share"])
            for share in shares.values():
                root = fixture / share
                if sorted(p.name for p in root.iterdir()) != ["output.txt", "seed.txt"]:
                    raise RuntimeError(f"{host}/{client}/{share}: unexpected share contents")
                if (root / "seed.txt").read_bytes() != share.encode() or (root / "output.txt").read_bytes() != share.encode():
                    raise RuntimeError(f"{host}/{client}/{share}: disk content differs")
            print(f"{client} on {host}: three mounted shares matched their independent disk contents", flush=True)


def run_directory_pages(scratch, clients, hosts):
    proxy = runpy.run_path(str(REPO / "docs/interop/Linux/observe.py"))["proxy"]
    # Fixed-length names produce 400-byte FILE_DIRECTORY_INFORMATION records.
    files = [(f"{i:04d}-{'x' * 154}-é.txt", i % 17) for i in range(3100)]
    for host in (*hosts, "samba"):
        fixture = scratch / f"pages-{host}"
        log = scratch / f"pages-{host}.log"
        if host == "samba":
            instance = samba(fixture, "server-signing", log)
        else:
            fixture.mkdir()
            instance = listen([*hosts[host], "-addr", "127.0.0.1:0", "-dir", str(fixture / "share")], log)
        root = fixture / "share"
        if host != "samba":
            root.mkdir()
        with instance as port:
            listing = root / "listing"
            listing.mkdir(parents=True)
            for name, size in reversed(files):
                (listing / name).write_bytes(bytes(size))
            previous = None
            for client, command in clients.items():
                result, wire = asyncio.run(trace_client(command, port, ["directory-pages"], proxy))
                if result.returncode:
                    raise RuntimeError(f"{client} on {host}: {result.stderr}")
                rows = result.stdout.splitlines()
                whole = [r.removeprefix("whole ") for r in rows if r.startswith("whole ")]
                paged = [r.removeprefix("paged ") for r in rows if r.startswith("paged ")]
                entries_per_page = 65536 // 400
                expected_count = entries_per_page if host == "go" else len(files)
                expected = [f"{name} {size}" for name, size in files[:expected_count]]
                if whole != expected or sorted(paged) != expected or len(rows) != 2 * expected_count:
                    raise RuntimeError(f"{client} on {host}: expected {expected_count} entries per listing, "
                                       f"received {len(whole)} whole and {len(paged)} paged")
                if previous is not None and paged != previous:
                    raise RuntimeError(f"Clients received different directory entry order on {host}")
                previous = paged
                queries = sum(count for (direction, event), count in wire.items()
                              if direction == "request" and event.startswith("QUERY_DIRECTORY "))
                eof = sum(count for (direction, event), count in wire.items()
                          if direction == "response" and event.startswith("QUERY_DIRECTORY ")
                          and "status=0x80000006" in event)
                successful_pages = 2 if host == "samba" else (expected_count + entries_per_page - 1) // entries_per_page
                expected_queries = 2 * (successful_pages + 1)
                if eof != 2 or queries != expected_queries:
                    raise RuntimeError(f"{client} on {host}: unexpected QUERY_DIRECTORY counts {queries}, EOF {eof}")
                print(f"{client} on {host}: {expected_count}/{len(files)} names and sizes in each listing, "
                      f"{queries} queries, {eof} end-of-directory responses", flush=True)


def run_directory_reads(scratch, clients, host):
    proxy = runpy.run_path(str(REPO / "docs/interop/Linux/observe.py"))["proxy"]
    listing = scratch / "share" / "listing"
    listing.mkdir(parents=True)
    (listing.parent / "empty").mkdir()
    for size, name in reversed(list(enumerate("abcde", start=1))):
        (listing / f"{name}.txt").write_bytes(bytes(size))

    expected = """\
zero-metadata names 1 [a.txt]
zero-metadata metadata 1 [b.txt:2]
zero-metadata names 1 [c.txt]
zero-metadata metadata 0 [d.txt:4 e.txt:5]
zero-metadata names 1 EOF
zero-metadata metadata 1 EOF
zero-metadata names 0 []
zero-metadata metadata -1 []
zero-names metadata 1 [a.txt:1]
zero-names names 1 [b.txt]
zero-names metadata 1 [c.txt:3]
zero-names names 0 [d.txt e.txt]
zero-names metadata 1 EOF
negative-metadata names 1 [a.txt]
negative-metadata metadata 1 [b.txt:2]
negative-metadata names 1 [c.txt]
negative-metadata metadata -2 [d.txt:4 e.txt:5]
negative-metadata names 1 EOF
negative-names metadata 1 [a.txt:1]
negative-names names 1 [b.txt]
negative-names metadata 1 [c.txt:3]
negative-names names -2 [d.txt e.txt]
negative-names metadata 1 EOF
negative-names names 1 EOF
negative-names metadata -1 []
negative-names names 0 []
short-metadata names 2 [a.txt b.txt]
short-metadata metadata 9 [c.txt:3 d.txt:4 e.txt:5]
short-metadata names 1 EOF
short-metadata metadata 1 EOF
short-names metadata 2 [a.txt:1 b.txt:2]
short-names names 9 [c.txt d.txt e.txt]
short-names metadata 1 EOF
short-names names 1 EOF
empty names 1 EOF
empty metadata 1 EOF
empty names 0 []
empty metadata -1 []
"""
    for api in ("metadata", "names", "rooted"):
        eof = "[]" if api == "metadata" else "nil"
        expected += f"""\
result {api} empty 1 {eof} EOF
result {api} empty 0 [] ok
result {api} empty -1 [] ok
result {api} short 9 [a.txt b.txt c.txt d.txt e.txt] ok
result {api} listing 1 {eof} EOF
result {api} listing 0 [] ok
result {api} listing -1 [] ok
result {api} first 1 [a.txt] ok
result {api} closed 5 nil readdir listing C0000008
result {api} closed 0 nil readdir listing C0000008
result {api} closed -1 nil readdir listing C0000008
result {api} closed 4 [b.txt c.txt d.txt e.txt] ok
result {api} closed 1 nil readdir listing C0000008
"""
    expected_queries = {
        ("request", "QUERY_DIRECTORY signed=True"): 37,
        ("response", "QUERY_DIRECTORY signed=True status=0x00000000"): 12,
        ("response", "QUERY_DIRECTORY signed=True status=0x80000006"): 13,
        ("response", "QUERY_DIRECTORY signed=True status=0xc0000008"): 12,
    }
    with listen([*host, "--addr", "127.0.0.1:0", "--dir", str(listing.parent)], scratch / "reads.log") as port:
        for client, command in clients.items():
            result, wire = asyncio.run(trace_client(command, port, ["directory-reads"], proxy))
            if result.returncode or result.stderr or result.stdout != expected:
                raise RuntimeError(f"{client} directory reads: {result}")
            queries = {key: count for key, count in wire.items() if key[1].startswith("QUERY_DIRECTORY ")}
            if queries != expected_queries:
                raise RuntimeError(f"{client} directory queries: {queries}")
            print(f"{client}: directory reads matched all {len(expected.splitlines())} results, "
                  f"{queries['request', 'QUERY_DIRECTORY signed=True']} signed queries", flush=True)


def record_case(host, client, command, target, root, dialect, policy, proxy, audit=None):
    signing = "required" if policy == "client-signing" else "optional"
    if audit is not None:
        proxy = partial(proxy, inspect_frame=audit.observe)
    result, counts = asyncio.run(trace_client(command, target, [dialect, signing], proxy))
    output = result.stdout.splitlines()
    stages = [line for line in output if not line.startswith("readback=")]
    readback = [line.removeprefix("readback=") for line in output if line.startswith("readback=")]
    complete = result.returncode == 0
    if (not stages or tuple(stages) != STAGES[:len(stages)] or
            complete != (stages[-1] == "complete") or complete == bool(result.stderr.strip()) or
            len(readback) != (1 if "close" in stages else 0)):
        raise RuntimeError(f"Invalid stage output for {host}/{client}/{dialect}/{policy}: {result}")
    case = {"host": host, "client": client, "dialect": dialect, "policy": policy,
            "completed": stages[:-1], "readback": readback[0] if readback else None,
            "failure": None if complete else {"stage": stages[-1], "error": result.stderr.strip()},
            "share_residue": sorted(path.name for path in root.iterdir()),
            "wire": [[direction, description, count] for (direction, description), count in counts.items()]}
    if audit is not None:
        case["handshake_audit"] = audit.summarize()
    return case


def run_matrix(scratch, output, clients, hosts, revision, audit_handshake=False, supplied_stream=False):
    proxy = runpy.run_path(str(REPO / "docs" / "interop" / "Linux" / "observe.py"))["proxy"]
    audit_class = runpy.run_path(str(FIXTURE / "handshake_audit.py"))["HandshakeAudit"] if audit_handshake else None

    def audit_for(dialect):
        if audit_class is not None and dialect in AUDITED_DIALECTS:
            return audit_class(int(dialect, 16))

    cases = []
    for policy in POLICIES:
        dialects = DIALECTS[2:] if policy == "encryption" else DIALECTS
        for host, command in hosts.items():
            if host == "go" and policy == "server-signing":
                continue
            option = "-" if host == "go" else "--"
            flags = [option + "addr", "127.0.0.1:0"]
            if host == "managed":
                flags += ["--dialect", "0311"]
            if policy == "encryption":
                flags.append(option + "require-encryption")
            if policy == "server-signing":
                flags.append("--require-signing")
            for dialect in dialects:
                for client, program in clients.items():
                    name = f"{host}-{policy}-{dialect}-{client}"
                    root = scratch / name
                    root.mkdir()
                    with listen([*command, *flags, option + "dir", str(root)], output / f"{name}.log") as port:
                        cases.append(record_case(host, client, program, port, root, dialect, policy, proxy,
                                                 audit_for(dialect)))

        fixture = scratch / f"samba-{policy}"
        with samba(fixture, policy, output / f"samba-{policy}.log") as port:
            root = fixture / "share"
            for dialect in dialects:
                for client, program in clients.items():
                    root.mkdir()
                    root.chmod(0o777)
                    cases.append(record_case("samba", client, program, port, root, dialect, policy, proxy,
                                             audit_for(dialect)))
                    root.rename(fixture / f"{dialect}-{client}")

    report = {
        "revisions": {**PINNED_REVISIONS, "managed": revision},
        "managed_transport": "supplied-stream" if supplied_stream else "owned",
        "toolchains": {"platform": platform.platform(), "python": platform.python_version(),
                       "go_client": version(["go", "version"], env=go_env("go1.22.2"), cwd=scratch)
                       if "go" in clients else None,
                       "go_server": version(["go", "version"], env=go_env("go1.26.0"), cwd=scratch),
                       "dotnet_sdk": version(["dotnet", "--version"]),
                       "dotnet_runtimes": version(["dotnet", "--list-runtimes"]).splitlines()},
        "payload_sha256": READBACK.split(":")[1],
        "unexercised": {"encryption": DIALECTS[:2], "go_server_signing": DIALECTS},
        "cases": cases,
    }
    if audit_handshake:
        report["handshake_audit"] = True
    (output / "dialect-matrix.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def version(command, **options):
    return subprocess.check_output(command, text=True, timeout=30, **options).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    matrix = parser.add_mutually_exclusive_group()
    matrix.add_argument("--list-shares", action="store_true", help="compare small and fragmented Samba share listings")
    matrix.add_argument("--multi-share", action="store_true", help="verify three disk shares on a single session")
    matrix.add_argument("--custom-auth", action="store_true", help="verify both hosts with the pinned JSON accounts")
    matrix.add_argument("--directory-pages", action="store_true", help="verify large listings against both servers and Samba")
    matrix.add_argument("--directory-reads", action="store_true", help="compare mixed directory reads on a local share")
    matrix.add_argument("--matrix", type=Path, help="write the per-dialect results and server logs to a new directory")
    matrix.add_argument("--verify-capture", type=Path, metavar="JSON", help="verify a saved dialect matrix")
    parser.add_argument("--verify", action="store_true", help="verify the new capture from --matrix")
    parser.add_argument("--legacy-managed-baseline", action="store_true",
                        help=f"use the historical {BASELINE_REVISION} managed expectations when verifying")
    parser.add_argument("--handshake-audit", action="store_true",
                        help="audit signatures and the first encrypted exchanges at SMB 2.0.2, 2.1 and 3.1.1")
    parser.add_argument("--supplied-stream", action="store_true",
                        help="run the managed matrix cases with a caller-owned NetworkStream")
    parser.add_argument("--managed-revision", default="HEAD", help="managed source revision for the matrix")
    args = parser.parse_args()
    if args.verify and not args.matrix:
        parser.error("--verify requires --matrix")
    if args.legacy_managed_baseline and not (args.verify or args.verify_capture):
        parser.error("--legacy-managed-baseline requires --verify or --verify-capture")
    if args.handshake_audit and not args.matrix:
        parser.error("--handshake-audit requires --matrix")
    if args.supplied_stream and not args.matrix:
        parser.error("--supplied-stream requires --matrix")
    if args.verify_capture:
        try:
            return verify_matrix(json.loads(args.verify_capture.read_text()), legacy_managed=args.legacy_managed_baseline)
        except (OSError, ValueError) as error:
            print(f"{args.verify_capture}: {error}", file=sys.stderr)
            return 1
    with tempfile.TemporaryDirectory(prefix="smb-client-example-") as tmp:
        scratch = Path(tmp)
        repo = REPO
        if args.matrix:
            args.matrix.mkdir(parents=True)
            revision = version(["git", "rev-parse", "--verify", args.managed_revision + "^{commit}"], cwd=REPO)
            repo = scratch / "managed"
            archive = scratch / "managed.tar"
            run(["git", "archive", "-o", str(archive), revision], cwd=REPO)
            with tarfile.open(archive) as source:
                source.extractall(repo, filter="data")

        clients = {}
        if not args.supplied_stream:
            client_env = go_env("go1.22.2")
            client = download(CLIENT, CLIENT_REVISION, CLIENT_ZIP_SHA256, client_env, scratch)
            go_client = scratch / "go-client"
            run(["go", "build", "-mod=readonly", "-o", str(go_client), str(FIXTURE / "client-example.go")],
                cwd=client, env=client_env)
            clients["go"] = [str(go_client)]
        if args.list_shares:
            clients["managed"] = ["dotnet", str(build_consumer(scratch, repo))]
            run_share_list(scratch, clients)
            return 0
        managed_server = repo / "src" / "Smb.Host"
        run(["dotnet", "build", str(managed_server), "-c", "Release", "-p:RestoreLockedMode=true"], cwd=repo)
        host_dll = managed_server / "bin" / "Release" / "net10.0" / "Smb.Host.dll"
        program = "DirectoryReadExample.cs.txt" if args.directory_reads else "ClientExample.cs.txt"
        consumer = build_consumer(scratch, repo, FIXTURE / program)
        clients["managed"] = ["dotnet", str(consumer)]
        if args.supplied_stream:
            clients["managed"].append("--supplied-stream")
        mode = "custom-auth" if args.custom_auth else "ntlm-auth"
        if args.multi_share:
            mode = "multi-share"
        managed_host = ["dotnet", str(host_dll), mode]
        if args.directory_reads:
            run_directory_reads(scratch, clients, managed_host)
            return 0

        server_env = go_env("go1.26.0")
        server = download(SERVER, SERVER_REVISION, SERVER_ZIP_SHA256, server_env, scratch)
        go_server = scratch / "go-server"
        server_source = str(FIXTURE / "dialect-server.go") if args.matrix else f"./examples/{mode}"
        run(["go", "build", "-mod=readonly", "-o", str(go_server), server_source], cwd=server, env=server_env)
        hosts = {"go": [str(go_server)], "managed": managed_host}
        if args.matrix:
            report = run_matrix(scratch, args.matrix, clients, hosts, revision,
                                audit_handshake=args.handshake_audit, supplied_stream=args.supplied_stream)
            if args.verify:
                return verify_matrix(report, legacy_managed=args.legacy_managed_baseline)
        elif args.multi_share:
            run_multi_share(scratch, clients, hosts)
        elif args.custom_auth:
            run_custom_auth(scratch, clients, hosts, server / "examples/custom-auth/users.json")
        elif args.directory_pages:
            run_directory_pages(scratch, clients, hosts)
        else:
            run_default(scratch, clients, hosts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
