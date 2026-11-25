#!/usr/bin/env python3
"""Compare the pinned Go example workflow with a NuGet-only .NET consumer."""

import argparse
import asyncio
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time


CLIENT = "github.com/hirochachacha/go-smb2@v1.1.0"
SERVER = "github.com/sonroyaalmerol/go-smb-server@v0.2.1-0.20260715123731-d07dc723a292"
CLIENT_REVISION = "82da9adcf15307deb147fbe4a0732d0e0b657e2c"
SERVER_REVISION = "d07dc723a2926177b4bc20c806d95cb2c3b1c70a"
FIXTURE = Path(__file__).resolve().parent
REPO = FIXTURE.parents[2]
PACKAGES = ["Smb.Authentication", "Smb.Cryptography", "Smb.Transport", "Smb.Wire", "Smb.Client"]
DIALECTS = ("0202", "0210", "0300", "0302", "0311")
POLICIES = ("ordinary", "client-signing", "server-signing", "encryption")
STAGES = ("dial", "mount", "create", "write", "seek", "read", "close", "delete", "unmount", "logoff", "complete")
PAYLOAD = b"Hello world!"
READBACK = f"{len(PAYLOAD)}:{hashlib.sha256(PAYLOAD).hexdigest()}"
ALPINE = "docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"
SAMBA_PACKAGE = "4.22.10-r0"


def go_env(version):
    return dict(os.environ, GOTOOLCHAIN=version, GOFLAGS="", GOWORK="off")


def download(module, revision, env, scratch):
    result = subprocess.check_output(["go", "mod", "download", "-json", module],
                                     cwd=scratch, env=env, text=True, timeout=60)
    source = json.loads(result)
    if source.get("Origin", {}).get("Hash") != revision:
        raise RuntimeError(f"Could not verify source revision for {module}")
    return Path(source["Dir"])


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


def build_consumer(scratch, repo):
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
    shutil.copyfile(FIXTURE / "ClientExample.cs.txt", consumer / "Program.cs")
    run(["dotnet", "restore", "--source", str(feed), "--packages", str(scratch / "nuget-cache")],
        cwd=consumer)
    run(["dotnet", "build", "-c", "Release", "--no-restore"], cwd=consumer)
    return consumer / "bin" / "Release" / "net10.0" / "Example.dll"


def run_default(scratch, clients, hosts):
    for host, command in hosts.items():
        option = "-" if host == "go" else "--"
        logoff = "invalid response error: unverified packet returned" if host == "go" else ""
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
def samba(fixture, policy, log):
    fixture.mkdir()
    signing = "mandatory" if policy == "server-signing" else "auto"
    encryption = "required" if policy == "encryption" else "off"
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
[share]
    path = /fixture/share
    read only = no
    guest ok = no
    valid users = alice
""")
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
        deadline = time.monotonic() + 60
        while (time.monotonic() < deadline and
               version(["podman", "inspect", "--format", "{{.State.Running}}", container]) == "true"):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as connection:
                    # Podman may accept connections before smbd starts.
                    connection.settimeout(0.2)
                    if connection.recv(1) == b"":
                        time.sleep(0.1)
                        continue
            except TimeoutError:
                yield port
                return
            except ConnectionError:
                time.sleep(0.1)
        raise RuntimeError(f"Samba failed to start. See {log}")
    finally:
        with log.open("w") as stream:
            subprocess.run(["podman", "logs", container], stdout=stream, stderr=subprocess.STDOUT, timeout=10)
        subprocess.run(["podman", "rm", "--force", "--ignore", container], capture_output=True, timeout=15)


async def trace_client(command, target, arguments, proxy):
    observed = asyncio.get_running_loop().create_future()

    async def observe_connection(reader, writer):
        try:
            observed.set_result(await proxy(reader, writer, "127.0.0.1", int(target)))
        except Exception as error:
            observed.set_exception(error)

    async with await asyncio.start_server(observe_connection, "127.0.0.1", 0) as relay:
        port = str(relay.sockets[0].getsockname()[1])
        result = await asyncio.to_thread(
            subprocess.run, [*command, port, *arguments], text=True, capture_output=True, timeout=20)
        wire = await asyncio.wait_for(observed, timeout=5)
    return result, wire


def record_case(host, client, command, target, root, dialect, policy, proxy):
    signing = "required" if policy == "client-signing" else "optional"
    result, counts = asyncio.run(trace_client(command, target, [dialect, signing], proxy))
    output = result.stdout.splitlines()
    stages = [line for line in output if not line.startswith("readback=")]
    readback = [line.removeprefix("readback=") for line in output if line.startswith("readback=")]
    complete = result.returncode == 0
    if (not stages or tuple(stages) != STAGES[:len(stages)] or
            complete != (stages[-1] == "complete") or complete == bool(result.stderr.strip()) or
            readback != ([READBACK] if "close" in stages else [])):
        raise RuntimeError(f"Invalid stage output for {host}/{client}/{dialect}/{policy}: {result}")
    requests = [entry for direction, entry in counts if direction == "request"]
    responses = [entry for direction, entry in counts if direction == "response"]
    mode = "0002" if signing == "required" else "0001"
    if not any(f"offers=0x{dialect} security=0x{mode}" in entry for entry in requests):
        raise RuntimeError(f"Missing pinned dialect or signing request: {requests}")
    negotiated = [entry for entry in responses if entry.startswith("NEGOTIATE") and "status=0x00000000" in entry]
    expected_server_mode = "0003" if policy == "server-signing" else "0001"
    if negotiated and not any(f"dialect=0x{dialect} security=0x{expected_server_mode}" in entry
                              for entry in negotiated):
        raise RuntimeError(f"Unexpected server dialect or signing policy: {responses}")
    expected_session_flags = "0004" if policy == "encryption" else "0000"
    if "mount" in stages and (
            not negotiated or not any("token=NTLMSSP-3" in entry for entry in requests) or
            not any(f"session_flags=0x{expected_session_flags}" in entry
                    and "status=0x00000000" in entry for entry in responses)):
        raise RuntimeError(f"Missing authenticated session or expected encryption policy: {counts}")
    return {"host": host, "client": client, "dialect": dialect, "policy": policy,
            "completed": stages[:-1], "readback": readback[0] if readback else None,
            "failure": None if complete else {"stage": stages[-1], "error": result.stderr.strip()},
            "share_residue": sorted(path.name for path in root.iterdir()),
            "wire": [[direction, description, count] for (direction, description), count in counts.items()]}


def run_matrix(scratch, output, clients, hosts, revision):
    proxy = runpy.run_path(str(REPO / "docs" / "interop" / "Linux" / "observe.py"))["proxy"]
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
                        cases.append(record_case(host, client, program, port, root, dialect, policy, proxy))

        fixture = scratch / f"samba-{policy}"
        with samba(fixture, policy, output / f"samba-{policy}.log") as port:
            root = fixture / "share"
            for dialect in dialects:
                for client, program in clients.items():
                    root.mkdir()
                    root.chmod(0o777)
                    cases.append(record_case("samba", client, program, port, root, dialect, policy, proxy))
                    root.rename(fixture / f"{dialect}-{client}")

    report = {
        "revisions": {"go_client": CLIENT_REVISION, "go_server": SERVER_REVISION, "managed": revision,
                      "samba_image": ALPINE, "samba_packages": SAMBA_PACKAGE},
        "toolchains": {"platform": platform.platform(), "python": platform.python_version(),
                       "go_client": version(["go", "version"], env=go_env("go1.22.2"), cwd=scratch),
                       "go_server": version(["go", "version"], env=go_env("go1.26.0"), cwd=scratch),
                       "dotnet_sdk": version(["dotnet", "--version"]),
                       "dotnet_runtimes": version(["dotnet", "--list-runtimes"]).splitlines()},
        "payload_sha256": READBACK.split(":")[1],
        "unexercised": {"encryption": DIALECTS[:2], "go_server_signing": DIALECTS},
        "cases": cases,
    }
    (output / "dialect-matrix.json").write_text(json.dumps(report, indent=2) + "\n")


def version(command, **options):
    return subprocess.check_output(command, text=True, timeout=30, **options).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, help="write the per-dialect results and server logs to a new directory")
    parser.add_argument("--managed-revision", default="HEAD", help="managed source revision for the matrix")
    args = parser.parse_args()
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

        client_env = go_env("go1.22.2")
        server_env = go_env("go1.26.0")
        client = download(CLIENT, CLIENT_REVISION, client_env, scratch)
        server = download(SERVER, SERVER_REVISION, server_env, scratch)
        go_client = scratch / "go-client"
        go_server = scratch / "go-server"
        run(["go", "build", "-mod=readonly", "-o", str(go_client), str(FIXTURE / "client-example.go")],
            cwd=client, env=client_env)
        server_source = str(FIXTURE / "dialect-server.go") if args.matrix else "./examples/ntlm-auth"
        run(["go", "build", "-mod=readonly", "-o", str(go_server), server_source], cwd=server, env=server_env)
        managed_server = repo / "src" / "Smb.Host"
        run(["dotnet", "build", str(managed_server), "-c", "Release", "-p:RestoreLockedMode=true"], cwd=repo)
        host_dll = managed_server / "bin" / "Release" / "net10.0" / "Smb.Host.dll"
        consumer = build_consumer(scratch, repo)
        clients = {"go": [str(go_client)], "managed": ["dotnet", str(consumer)]}
        hosts = {"go": [str(go_server)], "managed": ["dotnet", str(host_dll), "ntlm-auth"]}
        if args.matrix:
            run_matrix(scratch, args.matrix, clients, hosts, revision)
        else:
            run_default(scratch, clients, hosts)


if __name__ == "__main__":
    main()
