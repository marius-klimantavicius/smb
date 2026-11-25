#!/usr/bin/env python3
"""Run the pinned Go example workflow and a NuGet-only .NET consumer against both SMB hosts."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time


CLIENT = "github.com/hirochachacha/go-smb2@v1.1.0"
SERVER = "github.com/sonroyaalmerol/go-smb-server@v0.2.1-0.20260715123731-d07dc723a292"
FIXTURE = Path(__file__).resolve().parent
REPO = FIXTURE.parents[2]
PACKAGES = ["Smb.Authentication", "Smb.Cryptography", "Smb.Transport", "Smb.Wire", "Smb.Client"]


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


def build_consumer(scratch):
    feed = scratch / "feed"
    for package in PACKAGES:
        run(["dotnet", "pack", str(REPO / "src" / package), "-c", "Release", "-o", str(feed),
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


def main():
    with tempfile.TemporaryDirectory(prefix="smb-client-example-") as tmp:
        scratch = Path(tmp)
        client_env = go_env("go1.22.2")
        server_env = go_env("go1.26.0")
        client = download(CLIENT, "82da9adcf15307deb147fbe4a0732d0e0b657e2c", client_env, scratch)
        server = download(SERVER, "d07dc723a2926177b4bc20c806d95cb2c3b1c70a", server_env, scratch)
        go_client = scratch / "go-client"
        go_server = scratch / "go-server"
        run(["go", "build", "-mod=readonly", "-o", str(go_client), str(FIXTURE / "client-example.go")],
            cwd=client, env=client_env)
        run(["go", "build", "-mod=readonly", "-o", str(go_server), "./examples/ntlm-auth"],
            cwd=server, env=server_env)
        managed_server = REPO / "src" / "Smb.Host"
        run(["dotnet", "build", str(managed_server), "-c", "Release", "-p:RestoreLockedMode=true"])
        host_dll = managed_server / "bin" / "Release" / "net10.0" / "Smb.Host.dll"
        consumer = build_consumer(scratch)

        for host, command, option, logoff_result in [
            ("pinned Go", [str(go_server)], "-", "invalid response error: unverified packet returned"),
            ("managed", ["dotnet", str(host_dll), "ntlm-auth"], "--", ""),
        ]:
            for name, client_command in [
                ("pinned Go", [str(go_client)]),
                ("packaged .NET", ["dotnet", str(consumer)]),
            ]:
                root = Path(tempfile.mkdtemp(dir=scratch))
                log = root.with_suffix(".log")
                flags = [option + "addr", "127.0.0.1:0", option + "dir", str(root)]
                with listen(command + flags, log) as port:
                    result = subprocess.run(client_command + [port], text=True, capture_output=True, timeout=20)
                    if (result.returncode or result.stdout != "Hello world!\n" or any(root.iterdir()) or
                            result.stderr.strip() != logoff_result):
                        raise RuntimeError(f"{name} on {host}: exit {result.returncode}, stdout {result.stdout!r}, "
                                           f"stderr {result.stderr!r}, share contents {list(root.iterdir())}")
                    print(f"{name} on {host}: Hello world!, empty share, logoff {logoff_result or 'succeeded'}",
                          flush=True)


if __name__ == "__main__":
    main()
