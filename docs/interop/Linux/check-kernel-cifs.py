"""Classify the three sequential kernel mount cases using guest and SMB wire logs."""

import argparse
from pathlib import Path
import re


TARGETS = {
    "Samba": ("10.0.2.102", 30146),
    "Go": ("10.0.2.100", 31146),
    "CSharp": ("10.0.2.101", 32146),
}
PAYLOAD_HASH = "91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_security(name, attempts, protection):
    for attempt in attempts:
        require(len(attempt) >= 2 and attempt[0] ==
                "request: NEGOTIATE signed=False offers=0x0302 security=0x0002",
                f"{name}: guest did not require signing at SMB 3.0.2")
        reply = re.fullmatch(r"response: NEGOTIATE signed=False status=0x00000000 "
                             r"dialect=0x0302 security=0x0001 caps=0x([0-9a-f]{8})", attempt[1])
        require(reply, f"{name}: server did not advertise SMB 3.0.2 with signing enabled")
        require(bool(int(reply.group(1), 16) & 0x40) == (protection == "encrypt"),
                f"{name}: SMB encryption capability did not match the fixture profile")


def check_challenge(name, address, case, guest, attempts):
    require(case.count("mount error(22): Invalid argument") == 2 and
            case.count("valid-password mount exit=32") == 1,
            f"{name}: expected EINVAL and mount exit 32 for both attempts")

    mounts = re.split(r"CIFS: Attempting to mount //([^/]+)/share", guest)
    errors = [log for host, log in zip(mounts[1::2], mounts[2::2]) if host == address]
    require(len(errors) == 2 and all("CIFS: VFS: blob signature incorrect" in log and
            f"CIFS: VFS: \\\\{address} Send error in SessSetup = -22" in log for log in errors),
            f"{name}: guest did not report the wrapped challenge failure on both mounts")

    expected = (
        "request: NEGOTIATE signed=False offers=0x0302 ",
        "response: NEGOTIATE signed=False status=0x00000000 dialect=0x0302 ",
        "request: SESSION_SETUP signed=False token=NTLMSSP-1 format=raw ",
        "response: SESSION_SETUP signed=False status=0xc0000016 token=NTLMSSP-2 format=wrapped ",
    )
    for attempt in attempts:
        require(len(attempt) == len(expected) and
                all(line.startswith(prefix) for line, prefix in zip(attempt, expected)),
                f"{name}: SMB exchange did not stop at the wrapped Type 2 challenge")
    return "known mount failure at the wrapped Type 2 challenge (both passwords)"


def check_file_service(name, address, case, attempts, protection, matched_security):
    bad, good = attempts
    require(case.count("mount error(13): Permission denied") == 1 and
            bad[-1] == "response: SESSION_SETUP signed=False status=0xc000006d" and
            any(line.startswith("request: SESSION_SETUP signed=False token=NTLMSSP-3 ") for line in bad),
            f"{name}: missing wrong-password STATUS_LOGON_FAILURE control")
    require(any(line.startswith(f"//{address}/share /mnt/smb cifs ") for line in case) and
            not any(line.startswith("valid-password mount exit=") for line in case),
            f"{name}: no successful mount of the expected share")

    for marker in ("create/write passed", "flush passed", f"{PAYLOAD_HASH}  /readback.bin",
                   "stat passed (size=2097152)", "rename passed", "populated listing exit=0",
                   "empty listing exit=0", "remove and empty listing passed",
                   "unmount passed"):
        require(case.count(marker) == 1, f"{name}: missing or repeated guest stage {marker!r}")
    if protection == "encrypt":
        if matched_security:
            require(any(re.fullmatch(r"response: SESSION_SETUP signed=(True|False) "
                                     r"status=0x00000000 session_flags=0x0004", line) for line in good),
                    f"{name}: successful session did not require encryption")
        require("request: ENCRYPTED_TRANSFORM" in good and "response: ENCRYPTED_TRANSFORM" in good,
                f"{name}: missing two-way encrypted traffic for the successful mount")
    else:
        for cmd in ("TREE_CONNECT", "CREATE", "WRITE", "FLUSH", "READ", "QUERY_INFO", "SET_INFO"):
            require(f"request: {cmd} signed=True" in good and
                    f"response: {cmd} signed=True status=0x00000000" in good,
                    f"{name}: missing successful signed {cmd}")
        for status in ("0x00000000", "0x80000006"):
            require(any(line.startswith(f"response: QUERY_DIRECTORY signed=True status={status} ")
                        for line in good), f"{name}: missing signed directory status {status}")
    return "file workflow passed"


def check(guest, wire, protection, matched_security=False, require_managed_pass=False):
    blocks = re.split(r"^=== (\w+) //(\S+)/share:1445 ===$", guest, flags=re.MULTILINE)
    require(blocks[1::3] == list(TARGETS), "incomplete or unexpected guest cases")
    require("guest checks complete" in guest.splitlines(), "guest did not finish")
    by_port = {}
    for line in wire.splitlines():
        match = re.fullmatch(r"(\d+):\S+ #(\d+) ((?:request|response): .+)", line)
        if match:
            port, connection, description = match.groups()
            by_port.setdefault(int(port), {}).setdefault(int(connection), []).append(description)

    for name, address, block in zip(blocks[1::3], blocks[2::3], blocks[3::3]):
        expected_address, port = TARGETS[name]
        require(address == expected_address, f"{name}: unexpected guest target {address}")
        case = block.splitlines()
        require(case.count("bad-password mount exit=32") == 1,
                f"{name}: wrong-password mount did not fail normally")
        connections = by_port.get(port, {})
        require(len(connections) == 2, f"{name}: expected one SMB connection per password")
        attempts = [connections[key] for key in sorted(connections)]
        if matched_security:
            check_security(name, attempts, protection)
        results = [line for line in case if line.startswith("RESULT ")]
        if results == [f"RESULT {name} pass"]:
            outcome = check_file_service(name, address, case, attempts, protection, matched_security)
        elif results == [f"RESULT {name} mount-failed"] and (
                name == "Go" or name == "CSharp" and not require_managed_pass):
            outcome = check_challenge(name, address, case, guest, attempts)
        else:
            raise ValueError(f"{name}: unexpected mount result {results}")
        print(f"{name}: {outcome}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("protection", choices=("sign", "encrypt"))
    parser.add_argument("guest", type=Path)
    parser.add_argument("wire", type=Path)
    parser.add_argument("--matched-security", action="store_true")
    parser.add_argument("--require-managed-pass", action="store_true")
    args = parser.parse_args()
    try:
        check(args.guest.read_text(), args.wire.read_text(), args.protection,
              args.matched_security, args.require_managed_pass)
    except ValueError as error:
        parser.exit(1, f"{error}\n")
