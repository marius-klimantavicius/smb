#!/usr/bin/env python3
"""Compare pinned Go and the packaged SMB client before and after a share rename."""

from pathlib import Path
import difflib
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


def main():
    harness = runpy.run_path(str(HERE / "run-client-example.py"))
    env = harness["go_env"]("go1.22.2")
    with tempfile.TemporaryDirectory(prefix="smb-rename-metadata-") as directory:
        work = Path(directory)
        source = harness["download"](harness["CLIENT"], harness["CLIENT_REVISION"], harness["CLIENT_ZIP_SHA256"],
                                     env, work)
        go = work / "go-client"
        harness["run"](["go", "build", "-mod=readonly", "-o", go, HERE / "probe-go-rename-metadata.go"],
                       cwd=source, env=env)
        managed = harness["build_consumer"](work, harness["REPO"], HERE / "RenameMetadata.cs.txt")
        fixture = work / "samba"
        with harness["samba"](fixture, "ordinary", work / "samba.log") as port:
            root = fixture / "share"
            root.mkdir()
            root.chmod(0o777)
            observations = []
            for command in ([go], ["dotnet", managed]):
                observations.append(subprocess.check_output([*command, str(port)], text=True, timeout=30))
                if any(root.iterdir()):
                    raise AssertionError(f"{command} left entries on the Samba share: {list(root.iterdir())}")
    expected, actual = observations
    if expected != actual:
        raise AssertionError("".join(difflib.unified_diff(expected.splitlines(True), actual.splitlines(True),
                                                        fromfile="pinned go-smb2", tofile="managed client")))
    print("target\tphase\thandle name\tpath stat name\thandle stat name\tentry name\tsize\tallocation\t"
          "attributes\tGo mode\taccess ns\twrite ns")
    print(actual, end="")
    print("Rename and recreation metadata matched on Samba.")


if __name__ == "__main__":
    main()
