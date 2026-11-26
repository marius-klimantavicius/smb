#!/usr/bin/env python3
"""Compare public error messages from pinned Go and a NuGet-only consumer."""

from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


def main():
    harness = runpy.run_path(str(HERE / "run-client-example.py"))
    env = harness["go_env"]("go1.22.2")
    with tempfile.TemporaryDirectory(prefix="smb-error-messages-") as directory:
        work = Path(directory)
        source = harness["download"](harness["CLIENT"], harness["CLIENT_REVISION"], harness["CLIENT_ZIP_SHA256"],
                                     env, work)
        probe = source / "cmd" / "error-messages"
        probe.mkdir(parents=True)
        shutil.copyfile(HERE / "probe-go-error-messages.go", probe / "main.go")
        expected = subprocess.check_output(
            ["go", "run", "-mod=readonly", "./cmd/error-messages"],
            cwd=source, env=env, text=True, timeout=120).splitlines()
        consumer = harness["build_consumer"](work, harness["REPO"], HERE / "ErrorMessages.cs.txt")
        actual = subprocess.check_output(["dotnet", consumer], cwd=work, text=True, timeout=30).splitlines()

    for go, managed in zip(expected, actual, strict=True):
        if managed != go:
            raise ValueError(f"Expected {go!r}, got {managed!r}")
    print(f"All {len(expected)} exception messages match pinned go-smb2.")


if __name__ == "__main__":
    main()
