#!/usr/bin/env python3
"""Run the Windows Bindlink probe over SSH and check backing bytes on the host."""

import argparse
import base64
import hashlib
from pathlib import Path
import subprocess
import sys
import uuid


def fixture_bytes(multiplier, offset):
    return bytes((index * multiplier + offset) % 256 for index in range(4096))


def ssh_command(ssh, script):
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return [*ssh, f"powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}"]


def acknowledge(ssh, run_id, direction, match):
    result = "PASS" if match else "FAIL"
    # Publish the marker atomically so the guest sees it only after its contents are ready.
    script = f"""
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $dir = Join-Path ([IO.Path]::GetTempPath()) 'smb-bindlink-{run_id}'
        $tmp = Join-Path $dir '{direction}.tmp'
        [IO.File]::WriteAllText($tmp, '{result}')
        [IO.File]::Move($tmp, (Join-Path $dir '{direction}.ack'))
    """
    subprocess.run(ssh_command(ssh, script), stdin=subprocess.DEVNULL, timeout=20, check=True)


def run_probe(options, backing):
    run_id = uuid.uuid4().hex
    probe = Path(__file__).with_name("windows-bindlink-probe.ps1").read_bytes()
    payload = base64.b64encode(probe).decode("ascii")
    escaped_share = options.share.replace("'", "''")
    bootstrap = f"""
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $payload = [Convert]::FromBase64String([Console]::ReadLine())
        & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString($payload))) -Mode {options.mode} -Share '{escaped_share}' -RunId '{run_id}'
        exit $LASTEXITCODE
    """
    expected = {
        "Smb": [("virtual_write", fixture_bytes(71, 29)), ("backing_write", fixture_bytes(97, 43))],
        "SmbOnly": [("unc_write", fixture_bytes(97, 43))],
    }.get(options.mode, [])
    verified = 0
    complete = False
    with subprocess.Popen(
        ["timeout", "120", *ssh_command(options.ssh, bootstrap)], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
    ) as process:
        process.stdin.write(payload + "\n")
        process.stdin.close()
        for line in process.stdout:
            print(line, end="", flush=True)
            complete |= line.strip() == f"workflow={options.mode} PASS"
            if not line.startswith("VERIFY_BACKING "):
                continue
            direction = line.removeprefix("VERIFY_BACKING ").strip()
            if verified >= len(expected) or direction != expected[verified][0]:
                print(f"unexpected verification request {direction!r}", flush=True)
                continue
            try:
                actual = backing.read_bytes() if backing else b""
            except OSError as error:
                print(f"could not read host backing file: {error}", flush=True)
                actual = b""
            match = actual == expected[verified][1]
            print(f"host {direction} verified={match} bytes={len(actual)}"
                  f" sha256={hashlib.sha256(actual).hexdigest()}", flush=True)
            verified += int(match)
            acknowledge(options.ssh, run_id, direction, match)
        result = process.wait()
    print(f"ssh_exit={result} host_checks={verified}/{len(expected)}", flush=True)
    if options.mode == "Availability":
        return result
    return result or int(not complete or verified != len(expected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("Availability", "Local", "Smb", "SmbOnly"), default="Smb")
    parser.add_argument("--share", default=r"\\10.0.2.111\share")
    parser.add_argument("--backing-directory", type=Path, help="Empty disposable share on the server's disk")
    parser.add_argument("ssh", nargs=argparse.REMAINDER, help="SSH command after --")
    options = parser.parse_args()
    if options.ssh and options.ssh[0] == "--":
        options.ssh.pop(0)
    if not options.ssh:
        parser.error("pass the non-interactive SSH command after --")
    if options.mode in ("Availability", "Local"):
        return run_probe(options, None)

    directory = options.backing_directory
    if directory is None or not directory.is_dir() or any(directory.iterdir()):
        parser.error("pass an empty disposable --backing-directory")
    backing = directory / "backing.bin"
    with backing.open("xb") as file:
        file.write(fixture_bytes(17, 3))
    try:
        result = run_probe(options, backing)
    finally:
        backing.unlink()
        clean = not any(directory.iterdir())
        print(f"host_fixture_removed={clean}", flush=True)
    return result or int(not clean)


if __name__ == "__main__":
    sys.exit(main())
