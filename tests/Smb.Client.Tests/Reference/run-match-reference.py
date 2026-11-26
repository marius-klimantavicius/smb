#!/usr/bin/env python3
"""Compare standalone match results from pinned Go and a NuGet-only consumer."""

from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


def main():
    harness = runpy.run_path(str(HERE / "run-client-example.py"))
    env = harness["go_env"]("go1.22.2")
    cases = (HERE / "match-cases.tsv").read_text(encoding="utf-8").encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="smb-match-reference-") as directory:
        work = Path(directory)
        source = harness["download"](harness["CLIENT"], harness["CLIENT_REVISION"], harness["CLIENT_ZIP_SHA256"],
                                     env, work)
        expected = subprocess.check_output(
            ["go", "run", "-mod=readonly", HERE / "probe-go-match.go"],
            cwd=source, env=env, input=cases, timeout=120).decode().splitlines()
        consumer = harness["build_consumer"](work, harness["REPO"], HERE / "MatchResults.cs.txt")
        actual = subprocess.check_output(["dotnet", consumer], cwd=work, input=cases, timeout=30).decode().splitlines()

    print("normalize\tcase\tmatched\tshared error\terror message")
    for go, managed in zip(expected, actual, strict=True):
        if managed != go:
            raise ValueError(f"Expected {go!r}, got {managed!r}")
        print(go)
    print(f"All {len(expected)} match results agree with pinned go-smb2.")


if __name__ == "__main__":
    main()
