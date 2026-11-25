#!/usr/bin/env python3
"""Verify an existing, human-reviewed map. Supply any local clone containing the pin."""
import argparse
from collections import Counter, defaultdict
import csv
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

PIN = "47cd2e7744531465a983bf457bac38e6ad8f4684"
MODULE = "github.com/jcmturner/gokrb5/v8"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MAP = HERE.parent
ENV = {**os.environ, "GOWORK": "off", "GOFLAGS": "", "GOTOOLCHAIN": "local",
       "DOTNET_NOLOGO": "true", "CGO_ENABLED": "0"}
STATUSES = ("exact", "surface", "internal", "missing", "omitted", "test-only")


def run(*args, cwd=ROOT, env=ENV):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def build_packages(source, platform):
    template = '{{.ImportPath}}|{{join .GoFiles " "}}|{{len .TestGoFiles}}|{{len .XTestGoFiles}}'
    text = run("go", "list", "-find", "-mod=readonly", "-f", template, "./...", "./test/testdata",
               cwd=source, env={**ENV, "GOOS": platform, "GOARCH": "amd64"})
    packages = {}
    for line in text.splitlines():
        name, files, tests, external = line.split("|")
        pkg = "." if name == MODULE else name.removeprefix(MODULE + "/")
        packages[pkg] = (files.split(), int(tests) + int(external))
    return packages


def rows_by_package(source, reports, symbols):
    packages = build_packages(source, "linux")
    check(packages == build_packages(source, "windows"), "Linux and Windows file selections differ")
    expected = {(p, (Path(p) / f).as_posix()) for p, (files, _) in packages.items() for f in files}
    actual = set(tuple(row.split("\t")) for row in reports.splitlines())
    samples = set(source.glob("examples/*.go"))
    expected.update(("examples/" + path.name, "examples/" + path.name) for path in samples)
    check(actual == expected, f"Go build context and AST files differ: {actual ^ expected}")
    packages.update(("examples/" + path.name, ([path.name], 0)) for path in samples)
    by_package = defaultdict(Counter)
    for row in symbols:
        by_package[row["package"]][row["status"]] += 1
    output = ["\t".join(("package", "scope", "go_files", "test_files", "rows", *STATUSES))]
    for pkg, (files, count) in sorted(packages.items()):
        scope = "example" if pkg.startswith("examples/") else "test support" if pkg.startswith("test") else "library"
        statuses = by_package[pkg]
        output.append("\t".join(map(str, (pkg, scope, len(files), count, sum(statuses.values()),
                                            *(statuses[s] for s in STATUSES)))))
    return "\n".join(output) + "\n"


def check_fixture(source, row, file, line):
    upstream_file, upstream_line = row["go_source"].split(":")
    decl = (source.parent / upstream_file).read_text().splitlines()[int(upstream_line) - 1]
    literal = re.search(r'=\s*"([0-9a-fA-F]+)"\s*$', decl)
    check(literal is not None, f"{row['symbol']}: expected a Go hex fixture")
    contents = file.read_text().lower()
    candidates = contents.splitlines()[int(line) - 1].split("\t") if line else ["".join(contents.split())]
    check(literal[1].lower() in candidates, f"{row['symbol']}: fixture octets differ")


def check_readme_counts(summary, readme):
    packages = [row for row in csv.DictReader(summary.splitlines(), delimiter="\t") if row["scope"] == "library"]
    for status in STATUSES:
        if status == "test-only":
            continue
        count = sum(int(row[status]) for row in packages)
        expected = f"| `{status}` | {count:,} |"
        check(any(line.startswith(expected) for line in readme.splitlines()), f"README library count must be {count} for {status}")


def verify(checkout, refresh_packages, refresh_locations):
    with tempfile.TemporaryDirectory(prefix="gokrb5-api-") as scratch:
        work = Path(scratch)
        with (work / "source.tar").open("wb") as archive:
            subprocess.run(["git", "--no-replace-objects", "-C", checkout, "archive", PIN, "v8"],
                           stdout=archive, check=True)
        with tarfile.open(work / "source.tar") as archive:
            archive.extractall(work, filter="data")
        source = work / "v8"
        scan = subprocess.run(["go", "run", HERE / "inventory.go", source], cwd=ROOT, env=ENV,
                              check=True, capture_output=True, text=True)
        symbol_file = MAP / "symbols.tsv"
        with symbol_file.open() as stream:
            symbols = list(csv.DictReader(stream, delimiter="\t"))
        keys = ["\t".join(r[k] for k in ("package", "symbol", "kind", "go_source")) for r in symbols]
        check(len(set(keys)) == len(keys), "duplicate declaration rows")
        check(keys == scan.stdout.splitlines(), "pinned Go declarations or ordering differ")
        summary = rows_by_package(source, scan.stderr, symbols)
        check_readme_counts(summary, (MAP / "README.md").read_text())
        manifest = MAP / "packages.tsv"
        if not refresh_packages:
            check(manifest.read_text() == summary, "package summary differs (see --refresh-packages)")

        refs = ROOT / "tests/Kerberos.Tests/Reference"
        oracle = run("go", "run", "-mod=readonly", refs / "iana_registry_oracle.go", cwd=source)
        check(oracle == (refs / "iana-registry.txt").read_text(), "IANA registry fixture differs")
        run("dotnet", "build", HERE / "Catalog.csproj", "-c", "Release", "--nologo")
        catalog = defaultdict(set)
        for entry in run("dotnet", "run", "--project", HERE / "Catalog.csproj", "-c", "Release",
                         "--no-build", "--", ROOT / "src/Kerberos").splitlines():
            member, visibility, evidence = entry.split("\t")
            catalog[member, visibility].add(evidence)
        for row in symbols:
            name = f'{row["package"]}.{row["symbol"]}'
            member, evidence, status = row["managed_member"], row["managed_evidence"], row["status"]
            check(status in STATUSES, f"{name}: unknown status")
            if member != "-":
                visibility = "internal" if status == "internal" else "public"
                check(status in ("exact", "surface", "internal"), f"{name}: inconsistent status")
                locations = catalog[member, visibility]
                if evidence not in locations and refresh_locations and evidence.startswith("src/Kerberos/"):
                    file, _, line = evidence.rpartition(":")
                    matches = sorted(loc for loc in locations if loc.rpartition(":")[0] == file)
                    check(line.isdecimal() and len(matches) == 1,
                          f"{name}: review {member} at {evidence}; candidates: {matches}")
                    row["managed_evidence"] = evidence = matches[0]
                check(evidence in locations, f"{name}: {member} / {evidence}")
            else:
                check(status in ("missing", "omitted", "test-only"), f"{name}: no mapped target")
                path, _, line = evidence.partition(":")
                file = ROOT / path
                check(file.is_file(), f"{name}: missing review evidence")
                if line:
                    check(0 < int(line) <= len(file.read_text().splitlines()), f"{name}: invalid line")
                if row["package"] == "test/testdata" and file.suffix in (".hex", ".txt"):
                    check_fixture(source, row, file, line)
        if refresh_locations:
            with symbol_file.open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=symbols[0].keys(), delimiter="\t", lineterminator="\n")
                writer.writeheader()
                writer.writerows(symbols)
        if refresh_packages:
            manifest.write_text(summary)
    totals = Counter(r["status"] for r in symbols)
    print(f"{len(keys)} unique declarations and members. " + ", ".join(f"{s} {totals[s]}" for s in STATUSES))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--refresh-packages", action="store_true", help="rewrite the derived package summary")
    parser.add_argument("--refresh-locations", action="store_true",
                        help="update stale managed lines with one catalog match in the recorded file")
    args = parser.parse_args()
    verify(args.checkout.resolve(), args.refresh_packages, args.refresh_locations)
