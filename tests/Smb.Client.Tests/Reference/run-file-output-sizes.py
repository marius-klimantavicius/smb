#!/usr/bin/env python3
"""Check file output windows and credit headers on a disposable Samba share."""

import argparse
import asyncio
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
HARNESS = runpy.run_path(str(HERE / "run-client-example.py"))
OBSERVER = runpy.run_path(str(HARNESS["REPO"] / "docs/interop/Linux/observe.py"))
OPERATIONS = ("directory", "path-stat", "handle-stat", "seek-end", "statfs", "copy", "chmod", "symlink", "readlink")
VARIABLE_OUTPUT = {"QUERY_DIRECTORY", "QUERY_INFO.1.18", "IOCTL.0x000900a8"}
FIXED_OUTPUT = {"QUERY_INFO.1.5": 24, "QUERY_INFO.2.7": 32, "QUERY_INFO.1.4": 40,
                "IOCTL.0x00140078": 32, "IOCTL.0x001440f2": 24, "IOCTL.0x000900a4": 0}
FILE_QUERIES = VARIABLE_OUTPUT | FIXED_OUTPUT.keys()
INVALID_PARAMETER = "0xc000000d"


def wire_fields(direction, frame):
    while len(frame) >= 64 and frame.startswith(b"\xfeSMB"):
        charge, status, command, credit, flags, next_command, mid = struct.unpack_from("<HIHHIIQ", frame, 6)
        kind = OBSERVER["COMMANDS"][command]
        body = frame[64:next_command or len(frame)]
        detail = "-"
        if direction == "request":
            if kind == "QUERY_INFO":
                kind += f".{body[2]}.{body[3]}"
                detail = struct.unpack_from("<I", body, 4)[0]
            elif kind == "QUERY_DIRECTORY":
                detail = struct.unpack_from("<I", body, 28)[0]
            elif kind == "IOCTL":
                kind += f".0x{struct.unpack_from('<I', body, 4)[0]:08x}"
                detail = struct.unpack_from("<I", body, 44)[0]
        elif kind == "NEGOTIATE" and status == 0:
            dialect, = struct.unpack_from("<H", body, 4)
            caps, transact = struct.unpack_from("<II", body, 24)
            detail = f"dialect=0x{dialect:04x} caps=0x{caps:08x} max-transact={transact}"
        yield direction, mid, kind, charge, credit, "yes" if flags & 8 else "no", f"0x{status:08x}", detail
        if not next_command:
            break
        frame = frame[next_command:]


async def capture(command, port, dialect, credits, mode):
    wire = []

    async def proxy(reader, writer, host, target):
        def inspect(direction, frame):
            wire.extend(wire_fields(direction, frame))

        return await OBSERVER["proxy"](reader, writer, host, target, inspect_frame=inspect)

    result, _ = await HARNESS["trace_client"](command, port, [dialect, str(credits), mode], proxy)
    if result.returncode or result.stderr:
        raise RuntimeError(f"{dialect}/{credits}/{mode}: {result}")
    return dict(line.split("\t") for line in result.stdout.splitlines()), wire


def check(results, wire, dialect, credits, mode):
    invalid = dialect == "0302" and credits == 1 and mode != "bounded"
    expected = {op: INVALID_PARAMETER if invalid and op in ("directory", "handle-stat", "readlink") else "ok"
                for op in OPERATIONS}
    if results != expected:
        raise AssertionError(f"Unexpected API results: {results} != {expected}")

    requests = [row for row in wire if row[0] == "request" and row[2] in FILE_QUERIES]
    expected_kinds = ["QUERY_DIRECTORY"] * (1 if invalid else 2) + [
        "QUERY_INFO.1.18", "QUERY_INFO.1.5", "QUERY_INFO.2.7",
        "IOCTL.0x00140078", "QUERY_INFO.1.5", "IOCTL.0x001440f2",
        "QUERY_INFO.1.4", "IOCTL.0x000900a4", "IOCTL.0x000900a8"]
    if [row[2] for row in requests] != expected_kinds:
        raise AssertionError(f"Unexpected file query sequence: {requests}")

    window = 1048576 if dialect == "0302" and (credits == 128 or invalid) else 65536
    metadata = []
    for _, mid, kind, charge, requested, signed, _, output in requests:
        final, = [row for row in wire if row[:2] == ("response", mid) and row[6] != "0x00000103"]
        expected_charge = 16 if credits == 128 and kind in VARIABLE_OUTPUT else 1
        expected_output = FIXED_OUTPUT.get(kind, window)
        status = INVALID_PARAMETER if invalid and kind in VARIABLE_OUTPUT else "0x00000000"
        if kind == "QUERY_DIRECTORY" and metadata and not invalid:
            status = "0x80000006"
        if (charge, output, final[6], signed, final[5]) != (expected_charge, expected_output, status, "yes", "yes"):
            raise AssertionError(f"Unexpected {kind} request/reply: {charge=}, {output=}, {signed=}, {final=}")
        metadata.append((kind, charge, requested, final[4], output, status))
    if credits == 1 and any(requested != 1 or granted != 1 for _, _, requested, granted, _, _ in metadata):
        raise AssertionError(f"Expected one credit requested and granted for every file query: {metadata}")
    if (wire[-1][0], wire[-1][2], wire[-1][6]) != ("response", "LOGOFF", "0x00000000"):
        raise AssertionError(f"Unexpected final SMB message: {wire[-1]}")
    return metadata


def run(scratch, output):
    env = HARNESS["go_env"]("go1.22.2")
    source = HARNESS["download"](HARNESS["CLIENT"], HARNESS["CLIENT_REVISION"], HARNESS["CLIENT_ZIP_SHA256"],
                                 env, scratch)
    go = scratch / "go-client"
    HARNESS["run"](["go", "build", "-mod=readonly", "-o", go, HERE / "probe-go-file-output-sizes.go"],
                   cwd=source, env=env)
    managed = HARNESS["build_consumer"](scratch, HARNESS["REPO"], HERE / "FileOutputSizes.cs.txt")
    fixture = scratch / "samba"
    with HARNESS["samba"](fixture, "ordinary", scratch / "samba.log") as port:
        root = fixture / "share"
        listing = root / "listing"
        listing.mkdir(parents=True)
        root.chmod(0o777)
        seed = root / "seed.txt"
        seed.write_bytes(b"abc")
        seed.chmod(0o666)
        (listing / "entry").write_bytes(b"abc")
        print(f"go-smb2 {HARNESS['CLIENT_REVISION']} (Go 1.22.2)", file=output)
        print(f"Samba {HARNESS['SAMBA_PACKAGE']}, NTLMv2, signing optional, encryption off", file=output)
        print(f".NET SDK {subprocess.check_output(['dotnet', '--version'], text=True).strip()}", file=output)

        commands = {"go": [go], "bounded": ["dotnet", managed], "negotiated": ["dotnet", managed]}
        for dialect, credits in (("0302", 1), ("0302", 128), ("0202", 1)):
            comparisons = {}
            for mode, command in commands.items():
                results, wire = asyncio.run(capture(command, port, dialect, credits, mode))
                print(f"\nSMB 0x{dialect}, local limit {credits}, {mode}", file=output)
                for operation, result in results.items():
                    print(operation, result, sep="\t", file=output)
                print("direction\tmessage-id\tcommand\tcharge\trequest-or-grant\tsigned\tstatus\tdetail", file=output)
                query_ids = {mid for direction, mid, kind, *_ in wire if direction == "request" and kind in FILE_QUERIES}
                for row in wire:
                    if row[1] in query_ids or row[2] in ("NEGOTIATE", "SESSION_SETUP", "TREE_DISCONNECT", "LOGOFF"):
                        print(*row, sep="\t", file=output)
                output.flush()
                comparisons[mode] = check(results, wire, dialect, credits, mode)
                if sorted(path.name for path in root.iterdir()) != ["listing", "seed.txt"] or seed.read_bytes() != b"abc":
                    raise AssertionError("File operations left unexpected files or changed the seeded contents")
            if comparisons["go"] != comparisons["negotiated"]:
                raise AssertionError(f"Go and negotiated mode differ for {dialect}/{credits}: {comparisons}")
            if (dialect, credits) != ("0302", 1) and comparisons["go"] != comparisons["bounded"]:
                raise AssertionError(f"Go and bounded mode differ for {dialect}/{credits}: {comparisons}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new file for the API and SMB header records")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="smb-file-output-sizes-") as directory, args.output.open("x") as output:
        run(Path(directory), output)
    print("File output sizes, actual credit requests/grants and operation results matched the expected comparisons.")


if __name__ == "__main__":
    main()
