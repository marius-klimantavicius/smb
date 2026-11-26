#!/usr/bin/env python3
"""Compare rooted and share globs on the Ubuntu Samba reference fixture."""

import argparse
from contextlib import contextmanager
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
harness = runpy.run_path(str(HERE / "run-client-example.py"))
ROOTS = ("SHARE", "", "docs", "docs/", "./docs", "docs/child", "docs/.hidden",
         "docs/nope", "docs/n[o]pe", "docs/notes[1]")
PATTERNS = (
    "*", "?", "h*", "*.txt", "*.*", "[a-z]*", "?*/*", "*/h*", "*/?*.txt", "[ac]*/hello.txt",
    "hello.txt", "missing", "*/*/*.txt", "./*", "./*.txt", ".", "./", "", "child/*", "child/./*.txt",
    "child/../*.txt", "child/", "child//*.txt", "/*.txt", "//*.txt", "././*.txt", "*//*.txt",
    "*/./*.txt", "*/../*.txt", "././/*", ".*/*", "[abc]*/", "α/?.txt", "hello*.txt", "*/",
    "./missing/[", "[", "[-]", "*[-]", "*[-]*.txt", "*/*[-]", "*/*[", "missing/[-]", "missing/*[-]",
    "*a/[-]", "*/?[-]/*", "*/[/",
)
INPUT_DIGEST = "22b5200a65a9d1d7b765fb7e7830fb293eb088ebbc5002f475a4b97b4e3ac3d4"
GO_DIGEST = "636d276977858b2c44673a1f0c608f3f3d476f4008fb092cb438b944d00155fd"
GO_SHAPE_DIGEST = "f31614302ab8e9a9a21e8f407550fb2262a27fe690a52146bfa63ec322e9434c"
SIBLING_ERROR = r"readdir docs\notes1: response error: The object name is invalid."


def cases():
    for normalize, root, pattern in product(("1", "0"), ROOTS, PATTERNS):
        if normalize == "0":
            root, pattern = root.replace("/", "\\"), pattern.replace("/", "\\")
        if root in ("SHARE", ""):
            pattern = "docs\\" + pattern
        yield [normalize, root, pattern]


def json_lines(rows):
    return "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows)


@contextmanager
def samba(work, image):
    share = work / "share"
    for name in ("child", "ab", "notes[1]", "notes1", ".hidden", "α"):
        (share / "docs" / name).mkdir(parents=True)
    for name in ("hello.txt", "hello2.dat", ".hello", "ab/hello.txt", "child/hello.txt", "child/name.dat", "α/λ.txt"):
        (share / "docs" / name).touch()
    config = work / "smb.conf"
    config.write_text("""[global]
workgroup = WORKGROUP
server role = standalone server
server min protocol = SMB2_02
server max protocol = SMB3_11
disable netbios = yes
[share]
path = /fixture
read only = yes
valid users = alice
""")
    start = """id alice >/dev/null 2>&1 || useradd -M alice
printf '%s\\n' secret secret | smbpasswd -as alice
exec smbd -F --no-process-group"""
    container = subprocess.check_output(
        ["docker", "run", "-d", "-p", "127.0.0.1::445", "-v", f"{share}:/fixture:ro",
         "-v", f"{config}:/etc/samba/smb.conf:ro", image, "sh", "-ec", start],
        text=True, timeout=30).strip()
    try:
        ready = """import socket, time
for attempt in range(100):
    try:
        socket.create_connection(("127.0.0.1", 445), timeout=0.1).close()
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("smbd did not start")
"""
        subprocess.run(["docker", "exec", container, "python3", "-c", ready], check=True, timeout=20)
        binding = subprocess.check_output(["docker", "port", container, "445/tcp"], text=True, timeout=10)
        yield binding.strip().removeprefix("127.0.0.1:")
    finally:
        subprocess.run(["docker", "rm", "-fv", container], check=True, stdout=subprocess.DEVNULL, timeout=20)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samba_image", help="local Ubuntu Samba 4.19.5 fixture image")
    parser.add_argument("--preserve-shape", action="store_true", help="compare nil and empty results separately")
    args = parser.parse_args()
    queries = list(cases())
    inputs = json_lines(queries)
    if hashlib.sha256(inputs.encode()).hexdigest() != INPUT_DIGEST:
        raise ValueError("Generated cases differ from the recorded comparison")

    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix="smb-glob-reference-") as directory:
        work = Path(directory)
        env = harness["go_env"]("go1.22.2")
        source = harness["download"](harness["CLIENT"], harness["CLIENT_REVISION"], harness["CLIENT_ZIP_SHA256"],
                                     env, work)
        probe = work / "go-globs"
        subprocess.run(["go", "build", "-o", probe, HERE / "probe-go-globs.go"],
                       cwd=source, env=env, check=True, timeout=120)
        managed = harness["build_consumer"](work, harness["REPO"], HERE / "GlobResults.cs.txt")
        with samba(work, args.samba_image) as port:
            def observe(command):
                options = ["--preserve-shape"] if args.preserve_shape else []
                output = subprocess.check_output([*command, port, *options], input=inputs, text=True, timeout=120)
                return [json.loads(line) for line in output.splitlines()]

            go = observe([probe])
            dotnet = observe(["dotnet", managed])

    sibling_errors = 0
    sibling_empty_results = 0
    for query, reference, result in zip(queries, go, dotnet, strict=True):
        if query[1].endswith("notes[1]"):
            if reference == SIBLING_ERROR:
                sibling_errors += 1
                reference = None if args.preserve_shape else []
            elif args.preserve_shape and reference == []:
                sibling_empty_results += 1
                reference = None
        if result != reference:
            raise ValueError(f"{query}: expected {reference!r}, got {result!r}")
    digest = GO_SHAPE_DIGEST if args.preserve_shape else GO_DIGEST
    expected_empty = 16 if args.preserve_shape else 0
    observed_digest = hashlib.sha256(json_lines(go).encode()).hexdigest()
    if observed_digest != digest or (sibling_errors, sibling_empty_results) != (8, expected_empty):
        raise ValueError("Go reference results differ from the original Samba capture")
    differences = sibling_errors + sibling_empty_results
    print(f"{len(queries)} cases: {len(queries) - differences} equal results, "
          f"{differences} verified sibling-containment differences.")
    if args.preserve_shape:
        print(f"Go returned {sibling_errors} sibling lookup errors and {sibling_empty_results} explicit empty slices "
              "where the managed API returned null.")


if __name__ == "__main__":
    main()
