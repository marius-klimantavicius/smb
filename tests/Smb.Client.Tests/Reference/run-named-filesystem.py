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


def observe_context_error(client):
    # Instrument the verified test in the scratch copy, retaining its operations and assertions.
    source = client / "smb2_test.go"
    original = source.read_text()
    start = original.index("func TestContextError(")
    end = original.index("\nfunc ", start + 1)
    body = original[start:end].replace("\n\tcancel()", "\n\tcancel()" + """

    var value interface{}
    record := func(call string, value interface{}, err error) {
        result := map[string]interface{}{"value": value, "wrapper": nil, "operation": nil,
            "path": nil, "newPath": nil, "canceled": false, "timeout": false, "message": nil}
        cause := err
        switch e := err.(type) {
        case *os.PathError:
            result["wrapper"], result["operation"], result["path"] = "path", e.Op, e.Path
            cause = e.Err
        case *os.LinkError:
            result["wrapper"], result["operation"], result["path"], result["newPath"] = "link", e.Op, e.Old, e.New
            cause = e.Err
        case *smb2.ContextError:
            result["wrapper"] = "context"
        }
        if e, ok := cause.(*smb2.ContextError); ok {
            result["canceled"], result["timeout"] = e.Err == context.Canceled, e.Timeout()
        }
        if err != nil {
            result["message"] = err.Error()
        }
        data, marshalErr := json.Marshal(result)
        if marshalErr != nil {
            t.Fatal(marshalErr)
        }
        t.Logf("context-case %s %s", call, data)
    }
""", 1).replace("\n\t_, err = ", "\n\tvalue, err = ")
    body, checks = re.subn(r'\n\t(checkError[12]\("([^"]+)", err\))',
                           r'\n\trecord("\2", value, err)\n\tvalue = nil\n\t\1', body)
    seek = "f.Seek(0, io.SeekStart)"
    if checks != 39 or body.count("\n\t" + seek) != 3:
        raise RuntimeError("Unexpected pinned TestContextError inventory")
    for index in range(1, 4):
        body = body.replace("\n\t" + seek,
                            f'\n\tvalue, err = {seek}\n\trecord("rewind{index}", value, err)\n\tvalue = nil', 1)
    source.write_text(original[:start] + body + original[end:])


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


async def replay(port, config, client_src, command, is_go, prefix, context_only):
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
            mode = ["--context-error"] if context_only else []
            command = [*command, "filesystem-reference", *mode, "127.0.0.1", str(proxy_port),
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
    stdout = prefix.with_suffix(".stdout")
    if is_go:
        events = [json.loads(line) for line in stdout.read_text().splitlines()]
        context_error = {}
        for event in events:
            output = event.get("Output", "")
            if event.get("Test") == "TestContextError" and "context-case " in output:
                call, value = output.split("context-case ", 1)[1].split(" ", 1)
                if call in context_error:
                    raise RuntimeError(f"Duplicate Go cancellation observation for {call}")
                context_error[call] = json.loads(value)
        if context_only:
            status.check_returncode()
            cases = {event["Test"]: event["Action"] for event in events if "Test" in event
                     and event["Action"] in ("pass", "skip", "fail")}
            tests = {(SUITE["ROOT_PACKAGE"], test): {"result": outcome} for test, outcome in cases.items()}
            names = {"TestContextError"}
        else:
            tests = SUITE["named_results"](stdout, proxy_port)
            names = LIVE
            case = tests[SUITE["ROOT_PACKAGE"], "TestContextError"]
            diagnostics = [line for line in case.pop("output", []) if "context-case " not in line]
            if diagnostics:
                case["output"] = diagnostics
        if status.returncode != int(any(test["result"] == "fail" for test in tests.values())):
            raise RuntimeError(f"{prefix.name}: exit {status.returncode} differs from the named results")
        observed = {"checks": {test: tests[SUITE["ROOT_PACKAGE"], test] for test in sorted(names)},
                    "contextError": context_error}
    else:
        status.check_returncode()
        observed = json.loads(stdout.read_text())
    return {
        **observed,
        "connections": len(captures),
        "empty_connections": sum(not wire for wire, _ in captures),
        "wire": {" ".join(key): value for key, value in sorted(counts.items())},
        "replies": [reply for _, replies in captures for reply in replies],
    }


def run_fixture(name, port, config, roots, client_src, managed, root_reader, output, is_go, context_only):
    who = "go" if is_go else "managed"
    label = f"{name}-{who}-client"
    command = managed
    if is_go:
        command = ["go", "test", "-count=1", "-json", "-timeout=60s"]
        command += ["-run", "^TestContextError$", "."] if context_only else ["./..."]
    result = asyncio.run(replay(port, config, client_src, command, is_go, output / label, context_only))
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


def verify_context_error(go, managed, *, isolated):
    def expect(actual, expected, check):
        if actual != expected:
            raise RuntimeError(f"TestContextError {check}: expected {expected!r}, got {actual!r}")

    expect(go["checks"]["TestContextError"]["result"], "pass", "Go case")
    expect(managed["checks"]["TestContextError"], [], "managed case")
    go_cases, managed_cases = go["contextError"], managed["contextError"]
    expect(len(go_cases), 42, "Go observation count")
    expect(list(managed_cases), list(go_cases), "call order")
    for call, expected in go_cases.items():
        rewind = call.startswith("rewind")
        expect(expected["canceled"], not rewind, f"{call} Go context identity")
        expect(expected["timeout"], False, f"{call} Go timeout")
        if rewind:
            expect(expected["value"], 0, f"{call} position")
        if call == "readlink":
            expect(expected["value"], "", "Go readlink value")
            # ReadLinkAsync throws on error, so no string is returned to the caller.
            expected = {**expected, "value": None}
        expect(managed_cases[call], expected, call)

    if not isolated:
        return

    expect(managed["logoff"], None, "managed logoff")
    for run, disposal_close in [(go, 0), (managed, 1)]:
        expect(run["connections"], 2, "TCP connections")
        expect(run["empty_connections"], 1, "canceled dial without SMB traffic")
        expect(run["replies"], [(5, "", "0x00000000")], "root CREATE reply")
        for direction in ("request", "response"):
            commands = Counter()
            for key, count in run["wire"].items():
                observed_direction, command, *fields = key.split()
                if observed_direction != direction:
                    continue
                if direction == "response":
                    challenge = command == "SESSION_SETUP" and "token=NTLMSSP-2" in fields
                    status = "0xc0000016" if challenge else "0x00000000"
                    expect(f"status={status}" in fields, True, key)
                    if command == "SESSION_SETUP" and not challenge:
                        expect("session_flags=0x0000" in fields, True, "authenticated session flags")
                commands[command] += count
            expect(commands, Counter(NEGOTIATE=1, SESSION_SETUP=2, TREE_CONNECT=2, CREATE=1,
                                     CLOSE=disposal_close, TREE_DISCONNECT=2, LOGOFF=1), direction + " commands")
        expect(run["residue"], dict.fromkeys(run["residue"], {}), "share residue")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for observations and raw logs")
    parser.add_argument("--samba", action="store_true", help="also run the Samba 4.22.10 control with Podman")
    parser.add_argument("--context-error", action="store_true",
                        help="run only TestContextError on the managed disk example and optional Samba control")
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
        observe_context_error(client)
        modes = [("disk", "multi-share"), ("memory", "mem-backend")]
        root_reader = work / "root-reader"
        if args.context_error:
            modes = modes[:1]
        else:
            server = HARNESS["download"](HARNESS["SERVER"], SUITE["SERVER"], HARNESS["SERVER_ZIP_SHA256"], env, work)
            run(["go", "build", "-mod=readonly", "-o", root_reader, HERE / "probe-go-reference-operations.go"],
                cwd=client, env=env)

        for backend, mode in modes:
            hosts = [("managed", ["dotnet", str(managed_binaries["host"]), mode])]
            if not args.context_error:
                executable = work / mode
                run(["go", "build", "-mod=readonly", "-o", executable, f"./examples/{mode}"], cwd=server, env=env)
                hosts.insert(0, ("go", [str(executable)]))
            if backend == "memory":
                config["session"].update(user="guest", passwd="")
                config["tree_conn"].update(share1="share", share2="share")
            for host, command in hosts:
                label = f"{backend}-{host}-host"
                results = []
                for is_go, fixture in [(True, "go-client"), (False, "managed-client")]:
                    if backend == "disk":
                        with SUITE["running_server"](host, command, fixture, work, output) as (port, roots):
                            results.append(run_fixture(label, port, config, roots, client, managed,
                                                       root_reader, output, is_go, args.context_error))
                    else:
                        flag = "-addr" if host == "go" else "--addr"
                        with HARNESS["listen"]([*command, flag, "127.0.0.1:0"],
                                               output / f"{label}-{fixture}-server.log") as port:
                            results.append(run_fixture(label, port, config, {}, client, managed,
                                                       root_reader, output, is_go, args.context_error))
                verify_context_error(*results, isolated=args.context_error)
                if args.context_error:
                    print(f"{label}: 39 canceled calls, three local seeks, and cleanup verified", flush=True)
                else:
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
                results = [run_fixture("samba", port, config, {"tmp": root}, client, managed, root_reader, output, is_go,
                                       args.context_error)
                           for is_go in (True, False)]
            verify_context_error(*results, isolated=args.context_error)
            if args.context_error:
                print("samba: 39 canceled calls, three local seeks, and cleanup verified", flush=True)
            else:
                verify("samba", *results)
                print("samba: 14 mapped cases and empty share match", flush=True)


if __name__ == "__main__":
    main()
