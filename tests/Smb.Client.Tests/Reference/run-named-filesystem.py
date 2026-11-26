#!/usr/bin/env python3
"""Compare the pinned named filesystem checks and managed mappings at SMB 3.0."""

import argparse
import asyncio
from collections import Counter
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
HARNESS = runpy.run_path(str(HERE / "run-client-example.py"))
SUITE = runpy.run_path(str(HERE / "run-go-reference-suite.py"))
REPO = HARNESS["REPO"]
PROXY = runpy.run_path(str(REPO / "docs/interop/Linux/observe.py"))["proxy"]
LIVE = SUITE["LIVE_TESTS"]


def normalize(value):
    return re.sub(r"testDir-\d+-", "testDir-PID-", value)


def inspect_frame(direction, frame, pending, replies):
    while frame.startswith(b"\xfeSMB") and len(frame) >= 64:
        status, command, _, _, next_command, message_id = struct.unpack_from("<IHHIIQ", frame, 8)
        if direction == "request":
            if command == 5:
                offset, length = struct.unpack_from("<HH", frame, 108)
                pending[message_id] = normalize(frame[offset:offset + length].decode("utf-16-le"))
            if command == 11:
                pending[message_id] = f"0x{struct.unpack_from('<I', frame, 68)[0]:08x}"
        elif command in (5, 11, 14, 16) and status != 0x103:  # Exclude interim STATUS_PENDING.
            label = pending.pop(message_id, None)
            replies.append((command, label, f"0x{status:08x}"))
        if next_command < 64:
            break
        frame = frame[next_command:]


async def replay(port, config, client_src, command, is_go, prefix):
    connections = []

    async def relay(reader, writer):
        pending, replies = {}, []
        wire = await PROXY(reader, writer, "127.0.0.1", int(port),
                           inspect_frame=lambda direction, frame: inspect_frame(direction, frame, pending, replies))
        return wire, replies

    def observe(reader, writer):
        connections.append(asyncio.create_task(relay(reader, writer)))

    async with await asyncio.start_server(observe, "127.0.0.1", 0) as proxy:
        proxy_port = proxy.sockets[0].getsockname()[1]
        config["transport"]["port"] = proxy_port
        if is_go:
            (client_src / "client_conf.json").write_text(json.dumps(config))
        else:
            auth, tree = config["session"], config["tree_conn"]
            command = [*command, "filesystem-reference", "127.0.0.1", str(proxy_port),
                       auth["user"], auth["passwd"], auth["domain"], tree["share1"], tree["share2"]]
        with prefix.with_suffix(".stdout").open("w") as stdout, prefix.with_suffix(".stderr").open("w") as stderr:
            status = await asyncio.to_thread(subprocess.run, command, cwd=client_src, env=SUITE["GO_ENV"],
                                             stdout=stdout, stderr=stderr, timeout=120)
        captures = await asyncio.wait_for(asyncio.gather(*connections), 5)

    counts = Counter()
    for wire, _ in captures:
        counts.update(wire)
    negotiations = [(description, count) for (direction, description), count in counts.items()
                    if direction == "response" and description.startswith("NEGOTIATE ")]
    if len(negotiations) != 1 or "dialect=0x0300" not in negotiations[0][0] or negotiations[0][1] != 1:
        raise RuntimeError(f"{prefix.name}: expected one SMB 3.0 negotiation, got {negotiations}")
    if any("ENCRYPTED_TRANSFORM" in description for _, description in counts):
        raise RuntimeError(f"{prefix.name}: expected ordinary plaintext SMB traffic")
    if is_go:
        tests = SUITE["named_results"](prefix.with_suffix(".stdout"), proxy_port)
        if status.returncode != int(any(test["result"] == "fail" for test in tests.values())):
            raise RuntimeError(f"{prefix.name}: exit {status.returncode} differs from the named results")
        observed = {"checks": {test: tests[SUITE["ROOT_PACKAGE"], test] for test in sorted(LIVE)}}
    else:
        status.check_returncode()
        observed = json.loads(prefix.with_suffix(".stdout").read_text())
    return {
        **observed,
        "wire": {" ".join(key): value for key, value in sorted(counts.items())},
        "replies": [reply for _, replies in captures for reply in replies],
    }


def run_fixture(name, port, config, roots, client_src, managed, root_reader, output, is_go):
    who = "go" if is_go else "managed"
    label = f"{name}-{who}-client"
    command = ["go", "test", "-count=1", "-json", "-timeout=60s", "./..."] if is_go else managed
    result = asyncio.run(replay(port, config, client_src, command, is_go, output / label))
    config["transport"]["port"] = int(port)
    if roots:
        result["residue"] = SUITE["snapshot"](roots)
    else:
        names = subprocess.check_output([root_reader, "--list-root"], input=json.dumps(config),
                                        env=SUITE["GO_ENV"], text=True, timeout=20)
        result["residue"] = sorted(map(normalize, json.loads(names)))
    (output / f"{label}.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def verify(backend, go, managed):
    def expect(actual, expected, check):
        if actual != expected:
            raise RuntimeError(f"{backend} {check}: expected {expected!r}, got {actual!r}")

    missing_shares = [f"missing share {name} in []" for name in ("IPC$", "tmp", "tmp2")]
    invalid_stat = "invalid response error: broken query info response format"
    expect(set(managed["checks"]), LIVE, "managed case inventory")
    expect(managed["residue"], go["residue"], "residue")
    outcomes = {}
    if backend != "samba":
        outcomes["TestListSharenames"] = ("fail", missing_shares,
                                          "couldn't find share name IPC$ in []")
    if backend == "disk":
        directories = LIVE - {"TestListSharenames", "TestContextError"}
        for name in directories:
            path = f"testDir-PID-{name}"
            outcomes[name] = ("fail", [f"mkdir {path}: SmbAlreadyExistsException 0xc0000035 file already exists"],
                              f"mkdir {path}: file already exists")
        expect(go["residue"], {"documents": {f"testDir-PID-{name}": {"mode": "0o755", "type": "directory"}
                                            for name in directories}, "media": {}, "scratch": {}},
               "twelve empty directories")
        for run in (go, managed):
            expect(sorted((path, status) for command, path, status in run["replies"]
                          if command == 5 and path in go["residue"]["documents"]),
                   [(path, "0xc0000035") for path in sorted(go["residue"]["documents"])],
                   "first CREATE replies")
            expect([reply for reply in run["replies"] if reply[0] == 14], [], "directory queries")
    elif backend == "memory":
        outcomes.update({
            "TestDirFS": ("fail", ["walk from .: [.]", "walk from hello: [hello]"], "unexpected result"),
            "TestGlobFS": ("fail", ["hel?o.txt: null", "*: null", "*/*: null"], 'Glob("hel?o.txt") = []'),
            "TestReaddir": ("fail", ["populated directory count: 0"], "unexpected content length: 0"),
            "TestIsXXX": ("fail", ["read-only overwrite: success"], "unexpected error: <nil>"),
            "TestGlob": ("fail", [f"{pattern}: null" for pattern in
                                 ("ab[0-9].ext", "tes?", "dir[0-2]/ab[0-9].ext", "*/ab[0-9].ext", "*/abcd")],
                         "unexpected matches: [] != [testDir-PID-TestGlob\\ab1.ext"),
        })
        for name in ("TestFile", "TestChmod"):
            message = f"stat testDir-PID-{name}\\testFile: {invalid_stat}"
            outcomes[name] = ("fail", [message], message)
        root = "testDir-PID-TestSymlink"
        outcomes["TestSymlink"] = ("skip", [f"skip: symlink {root}\\linkToTestFile: "
                                          "0xc00000bb response error: The request is not supported."],
                                   "samba doesn't support reparse point")
        expect(len(go["residue"]), 36, "memory residue count")
        root = "testDir-PID-TestRemoveAll"
        expect([path for path in go["residue"] if path.startswith(root)],
               [root + suffix for suffix in (r"\hello", r"\hello.txt", r"\hello\hello.txt")], "RemoveAll residue")
        for run in (go, managed):
            replies = run["replies"]
            expect([status for command, _, status in replies if command == 14], ["0x80000006"] * 12,
                   "directory query status")
            expect([status for command, _, status in replies if command == 16], ["0x00000000"] * 2,
                   "malformed handle stat transport status")
            expect([reply for reply in replies if reply[:2] == (11, "0x000900a4")],
                   [(11, "0x000900a4", "0xc00000bb")], "set reparse point status")
            for path, status in [(r"TestIsXXX\Exist", "0xc0000035"), (r"TestIsXXX\notExist", "0xc0000034"),
                                 (r"TestRename\old", "0xc0000034")]:
                expect([reply for reply in replies if reply[0] == 5 and reply[1] == "testDir-PID-" + path and
                        reply[2] != "0x00000000"], [(5, "testDir-PID-" + path, status)], "CREATE " + path)
    else:
        expect(go["residue"], {"tmp": {}}, "Samba cleanup")
        link_root = "testDir-PID-TestSymlink"
        for run in (go, managed):
            failures = [(path, status) for command, path, status in run["replies"]
                        if command == 5 and status != "0x00000000"]
            for path, status in [(link_root + r"\linkToTestFile", "0x8000002d"),
                                 (link_root + link_root + r"\testFile", "0xc000003a"),
                                 (r"testDir-PID-TestIsXXX\aaa", "0xc0000022")]:
                expect([reply for reply in failures if reply[0] == path], [(path, status)], "CREATE " + path)

    for name in sorted(LIVE):
        outcome, notes, diagnostic = outcomes.get(name, ("pass", [], ""))
        case = go["checks"][name]
        expect(case["result"], outcome, name + " Go outcome")
        if diagnostic and diagnostic not in case["output"][0]:
            raise RuntimeError(f"{backend} {name}: unexpected first Go diagnostic {case['output'][0]!r}")
        expect(managed["checks"][name], notes, name + " managed observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for observations and raw logs")
    parser.add_argument("--samba", action="store_true", help="also run the Samba 4.22.10 control with Podman")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True)
    os.umask(0o022)
    config = json.loads((HERE / "reference-suite.json").read_text())["client_config"]

    run = HARNESS["run"]
    managed_binaries = {}
    for name, project in [("host", REPO / "src/Smb.Host"), ("tests", REPO / "tests/Smb.Client.Tests")]:
        run(["dotnet", "build", project, "-c", "Release", "-p:RestoreLockedMode=true"])
        managed_binaries[name] = project / "bin/Release/net10.0" / (project.name + ".dll")
    managed = ["dotnet", managed_binaries["tests"]]

    with tempfile.TemporaryDirectory(prefix="smb-named-filesystem-") as tmp:
        work = Path(tmp)
        env = SUITE["GO_ENV"]
        client = HARNESS["download"](HARNESS["CLIENT"], SUITE["CLIENT"], HARNESS["CLIENT_ZIP_SHA256"], env, work)
        server = HARNESS["download"](HARNESS["SERVER"], SUITE["SERVER"], HARNESS["SERVER_ZIP_SHA256"], env, work)
        root_reader = work / "root-reader"
        run(["go", "build", "-mod=readonly", "-o", root_reader, HERE / "probe-go-reference-operations.go"],
            cwd=client, env=env)

        for backend, mode in [("disk", "multi-share"), ("memory", "mem-backend")]:
            executable = work / mode
            run(["go", "build", "-mod=readonly", "-o", executable, f"./examples/{mode}"], cwd=server, env=env)
            if backend == "memory":
                config["session"].update(user="guest", passwd="")
                config["tree_conn"].update(share1="share", share2="share")
            for host, command in [("go", [str(executable)]), ("managed", ["dotnet", str(managed_binaries["host"]), mode])]:
                label = f"{backend}-{host}-host"
                results = []
                for is_go, fixture in [(True, "go-client"), (False, "managed-client")]:
                    if backend == "disk":
                        with SUITE["running_server"](host, command, fixture, work, output) as (port, roots):
                            results.append(run_fixture(label, port, config, roots, client, managed,
                                                       root_reader, output, is_go))
                    else:
                        flag = "-addr" if host == "go" else "--addr"
                        with HARNESS["listen"]([*command, flag, "127.0.0.1:0"],
                                               output / f"{label}-{fixture}-server.log") as port:
                            results.append(run_fixture(label, port, config, {}, client, managed,
                                                       root_reader, output, is_go))
                verify(backend, *results)
                print(f"{label}: 14 mapped cases and residue match", flush=True)

        if args.samba:
            config["session"].update(user="alice", passwd="secret")
            config["tree_conn"].update(share1="tmp", share2="tmp2")
            shares = (client / ".github/smb.conf").read_text().replace("/tmp", "/fixture/share")
            fixture = work / "samba"
            with HARNESS["samba"](fixture, "ordinary", output / "samba-server.log", shares=shares,
                                  startup_timeout=180) as port:
                root = fixture / "share"
                root.mkdir(mode=0o777)
                root.chmod(0o777)
                results = [run_fixture("samba", port, config, {"tmp": root}, client, managed, root_reader, output, is_go)
                           for is_go in (True, False)]
            verify("samba", *results)
            print("samba: 14 mapped cases and empty share match", flush=True)


if __name__ == "__main__":
    main()
