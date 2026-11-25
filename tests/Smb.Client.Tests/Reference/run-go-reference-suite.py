#!/usr/bin/env python3
"""Run the pinned standalone Go client suite against the two public SMB hosts."""

import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import time


CLIENT = "82da9adcf15307deb147fbe4a0732d0e0b657e2c"
SERVER = "d07dc723a2926177b4bc20c806d95cb2c3b1c70a"
GO_ENV = dict(os.environ, GOTOOLCHAIN="go1.26.0", GOWORK="off", GOFLAGS="")
SHARES = {"docs": "documents", "media": "media", "scratch": "scratch"}
ROOT_PACKAGE = "github.com/hirochachacha/go-smb2"
LIVE_TESTS = set("""
TestDirFS TestGlobFS TestReaddir TestFile TestSymlink TestIsXXX TestRename TestChtimes
TestChmod TestListSharenames TestServerSideCopy TestRemoveAll TestContextError TestGlob
""".split())


def archive(repository, revision, destination):
    data = subprocess.check_output(["git", "-C", str(repository), "archive", revision])
    with tarfile.open(fileobj=io.BytesIO(data)) as source:
        source.extractall(destination, filter="data")


def server_port(process, log):
    deadline = time.monotonic() + 15
    while process.poll() is None and time.monotonic() < deadline:
        match = re.search(r"server listening.*127\.0\.0\.1:(\d+)", log.read_text())
        if match:
            return int(match[1])
        time.sleep(0.05)
    raise RuntimeError(f"Server startup failed. See {log}")


def snapshot(roots):
    entries = {}
    for name, root in roots.items():
        entries[name] = {}
        for path in sorted(root.rglob("*")):
            metadata = path.lstat()
            mode = metadata.st_mode
            info = {"mode": oct(stat.S_IMODE(mode))}
            if stat.S_ISLNK(mode):
                info.update(type="symlink", target=os.readlink(path))
            elif stat.S_ISDIR(mode):
                info.update(type="directory")
            elif stat.S_ISREG(mode):
                data = path.read_bytes()
                info.update(type="file", bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                if path.name == "metadata.txt":
                    info.update(atime_unix_ns=metadata.st_atime_ns, mtime_unix_ns=metadata.st_mtime_ns)
            else:
                info.update(type="other")
            relative = re.sub(r"testDir-\d+-", "testDir-PID-", str(path.relative_to(root)))
            entries[name][relative] = info
    return entries


def named_results(path, port):
    tests = {}
    for line in path.read_text().splitlines():
        event = json.loads(line)
        if "Test" not in event:
            continue
        package = event["Package"]
        if package != ROOT_PACKAGE:
            package = package.removeprefix(ROOT_PACKAGE + "/")
        key = (package, event["Test"])
        test = tests.setdefault(key, {})
        action = event["Action"]
        if action in {"pass", "fail", "skip"}:
            test["result"] = action
        if action == "output":
            line = event["Output"].strip()
            if line and not line.startswith(("=== ", "--- ")):
                line = re.sub(r"testDir-\d+-", "testDir-PID-", line)
                test.setdefault("output", []).append(line.replace(f"127.0.0.1:{port}", "127.0.0.1:PORT"))
    if len(tests) != 35 or not all("result" in test for test in tests.values()):
        raise RuntimeError(f"Incomplete suite. See {path}")
    for name in LIVE_TESTS:
        test = tests[ROOT_PACKAGE, name]
        if test["result"] != "skip":
            continue
        if name == "TestSymlink" and any(line.endswith(": samba doesn't support reparse point")
                                          for line in test.get("output", [])):
            continue
        raise RuntimeError(f"Live fixture skipped {name}. See {path}")
    return tests


def run_probe(probe, config, roots, output, name):
    for directory, filename, data in [
        ("documents", "metadata.txt", b"metadata\n"),
        ("documents", "nested/seeded.txt", b"existing nested file\n"),
        ("documents", "remove-tree/child/file.txt", b"remove this tree\n"),
        ("media", "mounted.txt", b"second share\n"),
    ]:
        path = roots[directory] / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if filename == "metadata.txt":
            os.utime(path, (946684800, 946684800))
    before = snapshot(roots)
    # Restore the access time recorded before reading the seed to hash it.
    os.utime(roots["documents"] / "metadata.txt", (946684800, 946684800))
    with (output / f"{name}-probe.stderr").open("w") as stderr:
        raw = subprocess.check_output([str(probe)], input=json.dumps(config), stderr=stderr, text=True, timeout=30)
    return {"observations": json.loads(raw), "before": before, "after": snapshot(roots)}


@contextmanager
def running_server(name, command, fixture, work, output):
    roots = {share: work / name / fixture / share for share in SHARES.values()}
    for directory in roots.values():
        directory.mkdir(parents=True, mode=0o755)
    flags = "-" if name == "go" else "--"
    command = [*command, flags + "addr", "127.0.0.1:0"]
    for option, share in SHARES.items():
        command.extend([flags + option, str(roots[share])])
    log = output / f"{name}-{fixture}-server.log"
    with log.open("w") as log_stream, subprocess.Popen(command, stdout=log_stream, stderr=log_stream) as server:
        try:
            yield server_port(server, log), roots
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def run_suite(name, command, probe, work, output, config):
    events = output / f"{name}-suite.jsonl"
    with running_server(name, command, "suite", work, output) as (port, roots):
        config["transport"]["port"] = port
        client = work / "client"
        (client / "client_conf.json").write_text(json.dumps(config) + "\n")
        before = snapshot(roots)
        with events.open("w") as stdout, (output / f"{name}-suite.stderr").open("w") as stderr:
            suite = subprocess.run(["go", "test", "-count=1", "-json", "-timeout=60s", "./..."],
                                   cwd=client, env=GO_ENV, stdout=stdout, stderr=stderr, timeout=180)
        after = snapshot(roots)
        tests = named_results(events, port)
        if suite.returncode != 0 and not any(test["result"] == "fail" for test in tests.values()):
            raise RuntimeError(f"Suite exited with an error outside the named tests. See {events}")
    with running_server(name, command, "probe", work, output) as (port, roots):
        config["transport"]["port"] = port
        probe_run = run_probe(probe, config, roots, output, name)
    return tests, {"suite": {"exit_code": suite.returncode, "before": before, "after": after}, "probe": probe_run}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go_client", type=Path, help="Git repository containing the pinned go-smb2 commit")
    parser.add_argument("go_server", type=Path, help="Git repository containing the pinned go-smb-server commit")
    parser.add_argument("output", type=Path, help="new directory for JSON results and raw logs")
    parser.add_argument("--managed-revision", default="HEAD", help="committed .NET host revision")
    args = parser.parse_args()
    args.output.mkdir(parents=True)

    repo = Path(__file__).resolve().parents[3]
    managed_revision = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "--verify", args.managed_revision + "^{commit}"], text=True).strip()
    config = {
        "transport": {"type": "tcp", "host": "127.0.0.1", "port": 0},
        "conn": {"signing": False, "dialect": 0x0300},
        "session": {"type": "ntlm", "user": "alice", "passwd": "secret", "domain": "WORKGROUP"},
        "tree_conn": {"share1": "documents", "share2": "media"},
    }
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix="smb-go-reference-") as tmp:
        work = Path(tmp)
        archive(args.go_client, CLIENT, work / "client")
        archive(args.go_server, SERVER, work / "server")
        archive(repo, managed_revision, work / "managed-src")
        go_version = subprocess.check_output(["go", "version"], cwd=work / "server", env=GO_ENV, text=True).strip()
        dotnet_version = subprocess.check_output(["dotnet", "--version"], cwd=work / "managed-src", text=True).strip()
        probe = work / "probe"
        probe_source = Path(__file__).with_name("probe-go-reference-operations.go").resolve()
        subprocess.run(["go", "build", "-o", str(probe), str(probe_source)],
                       cwd=work / "client", env=GO_ENV, check=True)
        go_server = work / "go-server"
        subprocess.run(["go", "build", "-o", str(go_server), "./examples/multi-share"],
                       cwd=work / "server", env=GO_ENV, check=True)
        managed = work / "managed-src" / "src" / "Smb.Host" / "Smb.Host.csproj"
        subprocess.run(["dotnet", "build", str(managed), "-c", "Release", "-p:RestoreLockedMode=true"],
                       cwd=work / "managed-src", check=True)
        dll = managed.parent / "bin" / "Release" / "net10.0" / "Smb.Host.dll"
        go_tests, go_run = run_suite("go", [str(go_server)], probe, work, args.output, config)
        managed_tests, managed_run = run_suite("managed", ["dotnet", str(dll), "multi-share"], probe,
                                              work, args.output, config)
    if set(go_tests) != set(managed_tests):
        raise RuntimeError("The two suites reported different test inventories")
    config["transport"]["port"] = "ephemeral"
    report = {
        "revisions": {"go_client": CLIENT, "go_server": SERVER, "managed_host": managed_revision},
        "toolchains": {"go": go_version, "dotnet_sdk": dotnet_version},
        "client_config": config,
        "runs": {"go": go_run, "managed": managed_run},
        "tests": [
            {"package": package, "test": name, "go": go_tests[package, name], "managed": managed_tests[package, name]}
            for package, name in sorted(go_tests)
        ],
    }
    result_path = args.output / "reference-suite.json"
    result_path.write_text(json.dumps(report, indent=2) + "\n")
    differences = [name for (package, name), test in go_tests.items() if managed_tests[package, name] != test]
    differences.extend(section for section in go_run if managed_run[section] != go_run[section])
    if differences:
        raise SystemExit(f"Go and managed results differ in {', '.join(differences)}. See {result_path}")


if __name__ == "__main__":
    main()
