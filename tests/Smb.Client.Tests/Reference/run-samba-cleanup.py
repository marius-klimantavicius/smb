#!/usr/bin/env python3
"""Replay the same bulk file lifecycle with packaged C# and pinned Go on Samba."""

import argparse
import asyncio
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile
import time


HERE = Path(__file__).resolve().parent
HARNESS = runpy.run_path(str(HERE / "run-client-example.py"))
REPO = HARNESS["REPO"]
OBSERVER = runpy.run_path(str(REPO / "docs/interop/Linux/observe.py"))
STAGES = ("dial", "mount", "create", "write", "read-slices", "seek", "stat", "flush", "close",
          "remove-all", "unmount", "logoff")
PAYLOAD_SHA256 = "8c395e64c4d08ccff280b912d32b35f969be6c78db7afb2d1f4e14a506a9e9ec"


def wire_events(direction, frame):
    while len(frame) >= 64 and frame.startswith(b"\xfeSMB"):
        status, command, _, flags, next_command, message_id = struct.unpack_from("<IHHIIQ", frame, 8)
        body = frame[64:next_command or len(frame)]
        kind = OBSERVER["COMMANDS"][command]
        detail = "-"
        if kind == "NEGOTIATE":
            if direction == "request":
                mode, = struct.unpack_from("<H", body, 4)
                detail = f"security=0x{mode:04x}"
            elif status == 0:
                mode, dialect = struct.unpack_from("<HH", body, 2)
                detail = f"security=0x{mode:04x} dialect=0x{dialect:04x}"
        if kind == "SESSION_SETUP" and direction == "response" and status == 0:
            session_flags, = struct.unpack_from("<H", body, 2)
            detail = f"session-flags=0x{session_flags:04x}"
        if kind in ("READ", "WRITE") and direction == "request":
            length, offset = struct.unpack_from("<IQ", body, 4)
            detail = f"offset={offset} bytes={length}"
        if kind == "CREATE" and direction == "request":
            access, _, sharing, disposition = struct.unpack_from("<IIII", body, 24)
            detail = f"access=0x{access:08x} sharing=0x{sharing:02x} disposition={disposition}"
        yield (direction, kind, message_id, "yes" if flags & 8 else "no",
               "yes" if flags & 2 else "no", f"0x{status:08x}" if direction == "response" else "-", detail)
        if next_command < 64:
            break
        frame = frame[next_command:]


async def trace(command, port, policy, payload):
    connections = []

    async def relay(reader, writer):
        wire = []
        first = 0

        def inspect(direction, frame):
            nonlocal first
            now = time.monotonic_ns()
            if not wire:
                first = now
            wire.extend(((now - first) / 1e6, *event) for event in wire_events(direction, frame))

        await OBSERVER["proxy"](reader, writer, "127.0.0.1", port, inspect_frame=inspect)
        return wire

    def observe(reader, writer):
        connections.append(asyncio.create_task(relay(reader, writer)))

    async with await asyncio.start_server(observe, "127.0.0.1", 0) as server:
        proxy_port = str(server.sockets[0].getsockname()[1])
        result = await asyncio.to_thread(subprocess.run, [*command, proxy_port, policy, str(payload)],
                                         text=True, capture_output=True, timeout=40)
        wire = await asyncio.wait_for(asyncio.gather(*connections), timeout=5)
    return result, wire


def write_attempt(output, label, stages, wire, filename, disk):
    print(f"\n{label}", file=output)
    print("stage\tAPI ms\tresult", file=output)
    for row in stages:
        print(*row, sep="\t", file=output)
    print("wire ms\tdirection\tcommand\tmessage ID\tsigned\tasync\tstatus\tdetail", file=output)
    for stamp, *event in wire:
        print(f"{stamp:.3f}", *event, sep="\t", file=output)
    if disk is None:
        print("disk", filename, "absent", sep="\t", file=output)
    else:
        print("disk", filename, *disk, sep="\t", file=output)
    output.flush()


def check_attempt(policy, stages, wire):
    expected_mode = "0x0003" if policy == "mandatory" else "0x0001"
    if (tuple(row[0] for row in stages) != STAGES or
            any(row[2] != "ok" for row in stages[:7] + stages[-2:]) or
            not any(row[1:3] == ("response", "NEGOTIATE") and
                    row[-1] == f"security={expected_mode} dialect=0x0302" for row in wire) or
            not any(row[1:3] == ("response", "SESSION_SETUP") and row[-1] == "session-flags=0x0000" for row in wire) or
            any(row[4] != "yes" for row in wire if row[1] == "request" and row[2] not in ("NEGOTIATE", "SESSION_SETUP"))):
        raise RuntimeError(f"Incomplete or unexpected {policy} capture")


async def record(client, command, port, policy, payload, root, round_number, output):
    filenames = ("bulk-1.dat", "bulk-2.dat")
    if any(root.iterdir()):
        raise RuntimeError("Expected an empty share before each client process")
    result, connections = await trace(command, port, policy, payload)
    files = {path.name: (path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest())
             for path in sorted(root.iterdir())}
    reports = result.stdout.split("file\t")[1:]
    if result.stderr or len(reports) != len(filenames) or len(connections) != len(filenames):
        raise RuntimeError(f"Expected two complete probe reports and connections for {client}: {result}")
    if any(name not in filenames or file != (payload.stat().st_size, PAYLOAD_SHA256) for name, file in files.items()):
        raise RuntimeError(f"Unexpected Samba disk state: {files}")
    for attempt, (filename, report, wire) in enumerate(zip(filenames, reports, connections, strict=True), 1):
        name, *lines = report.splitlines()
        if name != filename:
            raise RuntimeError(f"Unexpected probe filename: {name}")
        stages = [line.split("\t", 2) for line in lines]
        label = f"{policy} round={round_number} client={client} attempt={attempt} process-exit={result.returncode}"
        write_attempt(output, label, stages, wire, filename, files.get(filename))
        check_attempt(policy, stages, wire)
        print(label, [row[2] for row in stages[7:10]], f"file remains={filename in files}", flush=True)
    if policy == "auto" and (result.returncode or files):
        raise RuntimeError(f"Optional-signing control failed for {client}")
    # Both sessions have logged off and the disk snapshot is recorded.
    for name in files:
        (root / name).unlink()


async def replay(args, scratch, output):
    revision = subprocess.check_output(["git", "rev-parse", "--verify", args.managed_revision + "^{commit}"],
                                       cwd=REPO, text=True).strip()
    archive = scratch / "managed.tar"
    HARNESS["run"](["git", "archive", "-o", archive, revision], cwd=REPO)
    repo = scratch / "managed"
    with tarfile.open(archive) as source:
        source.extractall(repo, filter="data")
    managed = ["dotnet", str(HARNESS["build_consumer"](scratch, repo, HERE / "SambaCleanup.cs.txt"))]
    payload = scratch / "payload.dat"
    HARNESS["run"]([*managed, str(payload)])
    if hashlib.sha256(payload.read_bytes()).hexdigest() != PAYLOAD_SHA256:
        raise RuntimeError("Payload differs from the broader Samba profile")

    env = HARNESS["go_env"]("go1.22.2")
    source = HARNESS["download"](HARNESS["CLIENT"], HARNESS["CLIENT_REVISION"], HARNESS["CLIENT_ZIP_SHA256"], env, scratch)
    go = scratch / "go-client"
    HARNESS["run"](["go", "build", "-mod=readonly", "-o", go, HERE / "probe-go-samba-cleanup.go"], cwd=source, env=env)
    commands = {"go": [str(go)], "managed": managed}
    print(f"managed {revision}", file=output)
    print(f"go {HARNESS['CLIENT_REVISION']}", file=output)
    print(f"samba {HARNESS['SAMBA_PACKAGE']} {HARNESS['ALPINE']}", file=output)
    print(f"payload {payload.stat().st_size} {PAYLOAD_SHA256}", file=output)
    print("SMB 3.0.2, 128 client credits, NTLMv2, encryption off", file=output)
    for policy in ("mandatory", "auto"):
        fixture = scratch / policy
        profile = "server-signing" if policy == "mandatory" else "ordinary"
        with HARNESS["samba"](fixture, profile, scratch / f"{policy}-samba.log") as port:
            root = fixture / "share"
            root.mkdir()
            root.chmod(0o777)
            for round_number in range(1, args.rounds + 1):
                order = ("go", "managed") if round_number % 2 else ("managed", "go")
                for client in order:
                    await record(client, commands[client], port, policy, payload, root, round_number, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new text file for the stage, wire and disk records")
    parser.add_argument("--managed-revision", default="ca8fd937f0410c0355223f5fbc955599ad487e0b")
    parser.add_argument("--rounds", type=int, default=3, help="paired runs per signing policy")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    with tempfile.TemporaryDirectory(prefix="smb-cleanup-") as temp, args.output.open("x") as output:
        asyncio.run(replay(args, Path(temp), output))


if __name__ == "__main__":
    main()
