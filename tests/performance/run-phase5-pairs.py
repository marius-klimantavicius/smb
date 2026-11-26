#!/usr/bin/env python3
"""Run Phase 5 loopback pairs using prebuilt servers and the GoReadWrite driver."""

import argparse
import itertools
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


TRANSFER = [
    ("read", 4096, 512, 4096),
    ("write", 4096, 512, 4096),
    ("mixed", 4096, 512, 4096),
    ("mixed", 65536, 64, 512),
    ("read", 1048576, 16, 128),
    ("write", 1048576, 16, 128),
    ("mixed", 1048576, 8, 35),
]
DISK = [
    ("create-write-close", 4096, 128, 1024),
    ("create-denied-write-close", 4096, 128, 1024),
]


def cpu_sample():
    with open("/proc/stat", encoding="ascii") as stat:
        cpu = {}
        for line in stat:
            name, *fields = line.split()
            if not name.startswith("cpu"):
                break
            values = list(map(int, fields[:8]))
            cpu[name] = (sum(values), values[3])
        return cpu


def nonidle(before, after, names):
    elapsed = sum(after[name][0] - before[name][0] for name in names)
    idle = sum(after[name][1] - before[name][1] for name in names)
    return 100 * (elapsed - idle) / elapsed


def activity(before, after, cores, siblings):
    return (
        nonidle(before, after, ["cpu"]),
        nonidle(before, after, cores),
        nonidle(before, after, siblings),
    )


def sample_dict(values, prefix):
    return " ".join(
        f"{prefix}_{name}={value:.1f}"
        for name, value in zip(("host", "cores", "smt"), values)
    )


def other_threads(core):
    topology = Path(f"/sys/devices/system/cpu/cpu{core}/topology/thread_siblings_list")
    siblings = set()
    for entry in topology.read_text().strip().split(","):
        first, _, last = entry.partition("-")
        siblings.update(range(int(first), int(last or first) + 1))
    return siblings - {core}


def wait_for_quiet(cores, siblings):
    before = cpu_sample()
    for _ in range(12):
        time.sleep(1)
        after = cpu_sample()
        quiet = activity(before, after, cores, siblings)
        if all(value <= cap for value, cap in zip(quiet, (20, 15, 10))):
            return quiet, True
        before = after
    return quiet, False


def client(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=95)


def endpoint(started, log):
    for _ in range(200):
        match = re.search(r"(?i)smb server listening.*?(127\.0\.0\.1:\d+)", log.read_text())
        if match:
            return match[1]
        if started.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError(f"Server failed to listen\n{log.read_text()}")


def run_variant(args, mode, order, trial, variant, workloads, cores, siblings, dialect="0302"):
    host = {
        "go": [args.build / ("go-311" if dialect == "0311" else f"go-{mode}")],
        "control": ["dotnet", args.build / "control-host/Smb.Host.dll"],
        "candidate": ["dotnet", args.build / "candidate-host/Smb.Host.dll"],
    }[variant]
    mode_flag = "-sign" if mode == "signed" else "-encrypt"
    if variant != "go":
        host += ["ntlm-auth" if mode == "signed" else "encrypted", "--dialect", dialect]
    label = f"mode={mode} trial={trial} order={order} variant={variant}"
    with tempfile.TemporaryDirectory(prefix="phase5-share.", dir=args.build) as temp:
        share = Path(temp) / "share"
        share.mkdir()
        log = Path(temp) / "server.log"
        with log.open("w") as stream:
            server = subprocess.Popen(
                [*host, "--addr", "127.0.0.1:0", "--dir", share],
                stdout=stream, stderr=subprocess.STDOUT,
            )
            try:
                common = [args.build / "client", "-addr", endpoint(server, log), mode_flag]
                for size in (4096, 1048576) if dialect == "0302" else (4096,):
                    probe = client([*common, "-dialect", f"0x{dialect}", "-size", str(size), "-probe"])
                    for line in (probe.stdout + probe.stderr).splitlines():
                        print(f"{label} probe_size={size} probe_dialect={dialect} {line}")
                    print(f"{label} probe_size={size} probe_dialect={dialect} probe_exit={probe.returncode}")
                    if probe.returncode and dialect == "0302":
                        return False

                passed = True
                for op, size, warm, count in workloads:
                    command = [*common, "-clients", "4", "-operation", op, "-size", str(size)]
                    name = f"{label} case={op}:{size}"
                    warmup = client([*command, "-count", str(warm)])
                    if warmup.returncode:
                        print(f"{name} warmup_exit={warmup.returncode} error={warmup.stderr.strip()!r}")
                        passed = False
                        continue
                    quiet, eligible = wait_for_quiet(cores, siblings)
                    before = cpu_sample()
                    result = client([*command, "-count", str(count)])
                    load = activity(before, cpu_sample(), cores, siblings)
                    print(
                        f"{name} quiet_start={int(eligible)} {sample_dict(quiet, 'before')} "
                        f"{sample_dict(load, 'during')} exit={result.returncode} {result.stdout.strip()}",
                        flush=True,
                    )
                    if result.returncode:
                        print(f"{name} error={result.stderr.strip()!r}")
                        passed = False
                return passed
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--mode", choices=("signed", "encrypted"), required=True)
    parser.add_argument("--group", choices=("transfer", "disk"), default="transfer")
    parser.add_argument("--case", action="append", metavar="OPERATION:BYTES")
    parser.add_argument("--trials", type=int, default=6)
    parser.add_argument("--first-trial", type=int, default=1)
    parser.add_argument("--probe-311", action="store_true")
    args = parser.parse_args()
    if args.trials < 1 or args.first_trial < 1:
        parser.error("trial count and first trial must be positive")
    args.build = args.build.resolve()
    affinity = os.sched_getaffinity(0)
    cores = sorted(affinity)
    siblings = [other_threads(core) for core in cores]
    if any(len(threads) != 1 or threads & affinity for threads in siblings):
        parser.error("pin the runner to one logical CPU on each selected two-thread core")
    siblings = sorted(next(iter(threads)) for threads in siblings)
    print(f"cores={cores} smt_siblings={siblings} group={args.group} mode={args.mode}", flush=True)
    cores, siblings = ([f"cpu{cpu}" for cpu in group] for group in (cores, siblings))
    workloads = TRANSFER if args.group == "transfer" else DISK
    if args.case:
        available = {f"{op}:{size}" for op, size, *_ in workloads}
        if set(args.case) - available:
            parser.error(f"valid cases for {args.group}: {', '.join(sorted(available))}")
        workloads = [case for case in workloads if f"{case[0]}:{case[1]}" in args.case]
    if args.probe_311:
        if args.mode != "encrypted":
            parser.error("--probe-311 requires --mode encrypted")
        for variant in ("go", "candidate"):
            run_variant(args, args.mode, "probe", 0, variant, [], cores, siblings, "0311")
    orders = list(itertools.permutations(("go", "control", "candidate")))
    passed = True
    for trial in range(args.first_trial, args.first_trial + args.trials):
        order = orders[(trial - 1) % len(orders)]
        for variant in order:
            if not run_variant(args, args.mode, ",".join(order), trial, variant, workloads, cores, siblings):
                passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
