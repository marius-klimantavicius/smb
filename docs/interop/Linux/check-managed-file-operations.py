#!/usr/bin/env python3
"""Check the managed disk share with libsmb2 and Samba smbclient over loopback."""

import argparse
import asyncio
import os
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory

from observe import proxy


REPO = Path(__file__).resolve().parents[3]
PAYLOAD = bytes(range(256)) * 8192
SEED = b"native SMB seed\n"


async def run_client(port, command, encrypted=False, **kwargs):
    completion = asyncio.get_running_loop().create_future()

    async def forward(reader, writer):
        try:
            completion.set_result(await proxy(reader, writer, "127.0.0.1", int(port)))
        except Exception as error:
            completion.set_exception(error)

    def execute(relay_port):
        return subprocess.run(command(relay_port), capture_output=True, timeout=12, **kwargs)

    async with await asyncio.start_server(forward, "127.0.0.1", 0) as relay:
        relay_port = relay.sockets[0].getsockname()[1]
        result = await asyncio.to_thread(execute, relay_port)
        wire = await asyncio.wait_for(completion, timeout=5)
    assert any("dialect=0x0302" in line for _, line in wire), (result.stderr, wire)
    if encrypted:
        for direction in ("request", "response"):
            assert wire[direction, "ENCRYPTED_TRANSFORM"] > 0, wire
    else:
        assert wire["request", "TREE_CONNECT signed=True"] > 0, wire
        assert wire["response", "TREE_CONNECT signed=True status=0x00000000"] > 0, wire
    return result, wire


def check_libsmb2(port, binary, directory, password_file, encrypted):
    options = "sec=ntlmssp&vers=3.02&sign&timeout=5"
    if encrypted:
        options += "&seal"
    env = dict(os.environ, NTLM_USER_FILE=str(password_file))

    def call(operation, name, *args, data=None, missing=False):
        def command(relay):
            url = f"smb://WORKGROUP;alice@127.0.0.1:{relay}/share/{name}?{options}"
            return [binary, operation, url, *args]

        result, wire = asyncio.run(run_client(port, command, encrypted, env=env, input=data))
        if missing:
            expected = b"STATUS_OBJECT_NAME_NOT_FOUND" if operation == "get" else b"failed (-2)"
            assert result.returncode == 1 and expected in result.stderr, (operation, result.stderr)
        else:
            assert result.returncode == 0, (operation, result.stderr)
        if not encrypted:
            command_name = {"put-flush": "FLUSH", "stat": "QUERY_INFO", "fstat": "QUERY_INFO",
                            "get": "CREATE", "rename": "SET_INFO", "unlink": "CLOSE"}[operation]
            assert wire["request", f"{command_name} signed=True"] > 0, wire
            status = "0xc0000034" if missing else "0x00000000"
            assert wire["response", f"{command_name} signed=True status={status}"] > 0, wire
        return result

    name, renamed = "payload.bin", "renamed.bin"
    upload = call("put-flush", name, data=PAYLOAD)
    assert b"flush passed" in upload.stderr and (directory / name).read_bytes() == PAYLOAD
    for operation in ("fstat", "stat"):
        assert call(operation, name).stdout.startswith(b"size=2097152 type=0 "), operation
    call("stat", "missing.bin", missing=True)
    call("rename", "missing.bin", "unused.bin", missing=True)
    call("unlink", "missing.bin", missing=True)
    call("get", "missing.bin", missing=True)
    assert list(directory.iterdir()) == [directory / name]
    assert call("get", name).stdout == PAYLOAD
    call("rename", name, renamed)
    assert not (directory / name).exists() and (directory / renamed).read_bytes() == PAYLOAD
    assert call("get", renamed).stdout == PAYLOAD
    call("unlink", renamed)
    call("get", renamed, missing=True)
    assert not list(directory.iterdir())


def check_smbclient(port, binary, directory, work, credentials, encrypted):
    protection = "encrypt" if encrypted else "sign"

    def call(operation, expected_command):
        def command(relay):
            return [binary, "//127.0.0.1/share", "-I", "127.0.0.1", "-p", str(relay), "-s", "/dev/null",
                    "-m", "SMB3_02", "--option=client min protocol=SMB3_02", "--use-kerberos=off",
                    "-A", str(credentials), f"--client-protection={protection}", "-c", operation]

        result, wire = asyncio.run(run_client(port, command, encrypted=encrypted, cwd=work, text=True))
        assert result.returncode == 0, (operation, result.stdout, result.stderr)
        assert any(direction == "request" and line.startswith("SESSION_SETUP") and "token=NTLMSSP-3" in line
                   for direction, line in wire), wire
        if not encrypted:
            assert wire["request", f"{expected_command} signed=True"] > 0, wire
            assert wire["response", f"{expected_command} signed=True status=0x00000000"] > 0, wire
        return result.stdout, wire

    name, renamed = "roundtrip-long-name.bin", "roundtrip-renamed.bin"
    (directory / "seed.txt").write_bytes(SEED)
    (work / "payload.bin").write_bytes(PAYLOAD)
    call("get seed.txt seed-read.bin", "READ")
    assert (work / "seed-read.bin").read_bytes() == SEED
    call(f"put payload.bin {name}", "WRITE")
    assert (directory / name).read_bytes() == PAYLOAD
    call(f"get {name} payload-read.bin", "READ")
    assert (work / "payload-read.bin").read_bytes() == PAYLOAD
    info, wire = call(f"allinfo {name}", "QUERY_INFO")
    if not encrypted:
        assert wire["response", "QUERY_INFO signed=True status=0xc00000bb"] == 1, wire
    assert "attributes:" in info and "stream: [::$DATA], 2097152 bytes" in info, info
    listing, _ = call(f"ls {name}", "QUERY_DIRECTORY")
    assert name in listing and "2097152" in listing, listing
    call(f"rename {name} {renamed}", "SET_INFO")
    assert not (directory / name).exists() and (directory / renamed).read_bytes() == PAYLOAD
    call(f"del {renamed}", "CLOSE")
    assert list(directory.iterdir()) == [directory / "seed.txt"]
    (directory / "seed.txt").unlink()

    parent = directory / "nested"
    composed, decomposed = "café", "cafe\u0301"
    name, renamed = "score-𝄞.bin", "renamed-𝄞.bin"
    call("mkdir nested", "CREATE")
    for component, local, contents in ((composed, "payload.bin", PAYLOAD), (decomposed, "seed-read.bin", SEED)):
        folder = parent / component
        remote_folder = f"nested\\{component}"
        remote = f"{remote_folder}\\{name}"
        call(f'mkdir "{remote_folder}"', "CREATE")
        call(f'put {local} "{remote}"', "WRITE")
        assert list(folder.iterdir()) == [folder / name], list(directory.iterdir())
        assert (folder / name).read_bytes() == contents
        info, _ = call(f'allinfo "{remote}"', "QUERY_INFO")
        assert f"stream: [::$DATA], {len(contents)} bytes" in info, info
        listing, _ = call(f'cd "{remote_folder}"; ls "{name}"', "QUERY_DIRECTORY")
        assert name in listing, listing
        call(f'get "{remote}" nested-read.bin', "READ")
        assert (work / "nested-read.bin").read_bytes() == contents

    folder = parent / composed
    call(f'rename "nested\\{composed}\\{name}" "nested\\{composed}\\{renamed}"', "SET_INFO")
    assert list(folder.iterdir()) == [folder / renamed]
    assert (folder / renamed).read_bytes() == PAYLOAD
    call(f'del "nested\\{composed}\\{renamed}"', "CLOSE")
    assert not list(folder.iterdir()) and (parent / decomposed / name).read_bytes() == SEED
    call(f'del "nested\\{decomposed}\\{name}"', "CLOSE")
    (parent / decomposed).rmdir()
    folder.rmdir()
    parent.rmdir()
    assert not list(directory.iterdir())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=Path, help="Path to the Release Smb.Host.dll")
    parser.add_argument("libsmb2_client", type=Path, help="Path to the built libsmb2-client wrapper")
    parser.add_argument("--smbclient", default="smbclient", help="Path to the Samba client executable")
    args = parser.parse_args()
    listen = runpy.run_path(str(REPO / "tests/Smb.Client.Tests/Reference/run-client-example.py"))["listen"]
    smbclient = str(Path(args.smbclient).resolve()) if "/" in args.smbclient else args.smbclient

    with TemporaryDirectory(prefix="smb-managed-file-operations-") as temporary:
        scratch = Path(temporary)
        password_file, credentials = scratch / "ntlm-users", scratch / "smbclient-auth"
        password_file.write_text("WORKGROUP:alice:secret\n")
        credentials.write_text("username = alice\npassword = secret\ndomain = WORKGROUP\n")
        for file in (password_file, credentials):
            file.chmod(0o600)
        for profile in ("sign", "sign-required", "encrypt"):
            share, work = scratch / f"{profile}-share", scratch / f"{profile}-client"
            share.mkdir()
            work.mkdir()
            mode = "encrypted" if profile == "encrypt" else "ntlm-auth"
            host = ["dotnet", str(args.host.resolve()), mode, "--addr", "127.0.0.1:0", "--dir", str(share),
                    "--dialect", "0302"]
            if profile == "sign-required":
                host.append("--require-signing")
            with listen(host, scratch / f"{profile}.log") as port:
                check_libsmb2(port, str(args.libsmb2_client.resolve()), share, password_file, profile == "encrypt")
                print(f"PASS libsmb2 {profile}", flush=True)
                check_smbclient(port, smbclient, share, work, credentials, profile == "encrypt")
                print(f"PASS smbclient {profile}", flush=True)
                assert not list(share.iterdir())


if __name__ == "__main__":
    main()
