#!/usr/bin/env python3
"""Compare direct SMB2 NEGOTIATE responses on disposable loopback listeners."""

import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time


GO_MODULE = "github.com/sonroyaalmerol/go-smb-server@v0.2.1-0.20260715123731-d07dc723a292"
SMB2 = b"\xfeSMB"
ALL_OFFERS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
PROFILES = (
    ("reused endpoint", ALL_OFFERS[1:], 0x0002),
    ("2022 default control", ALL_OFFERS, 0x0001),
    ("2025 default control", ALL_OFFERS, 0x0002),
)


def build_go(work):
    env = dict(os.environ, GOTOOLCHAIN="go1.26.0", GOWORK="off")
    module = subprocess.check_output(
        ["go", "mod", "download", "-json", GO_MODULE], cwd=work, env=env, text=True
    )
    upstream = Path(json.loads(module)["Dir"])
    example = upstream / "examples/ntlm-auth/main.go"
    source = example.read_text(encoding="utf-8")
    option = "server.WithAddr(*addr),"
    if source.count(option) != 1:
        raise RuntimeError("Could not locate the pinned Go example's server options")
    limited = work / "ntlm-21.go"
    limited.write_text(source.replace(option, option + "\n\t\tserver.WithDialect(0x0210),"), encoding="utf-8")
    builds = ((work / "go-default", "./examples/ntlm-auth"), (work / "go-21", limited))
    for binary, target in builds:
        subprocess.run(["go", "build", "-mod=readonly", "-o", binary, target], cwd=upstream, env=env, check=True)
    return tuple([str(binary)] for binary, _ in builds)


def context(kind, data):
    entry = struct.pack("<HHI", kind, len(data), 0) + data
    return entry + bytes(-len(entry) % 8)


def negotiate_request(dialects, security_mode):
    header = bytearray(64)
    struct.pack_into("<4sH", header, 0, SMB2, len(header))
    struct.pack_into("<H", header, 14, 32)  # CreditRequest
    offers = struct.pack(f"<{len(dialects)}H", *dialects)
    padding = bytes(-(len(header) + 36 + len(offers)) % 8)
    context_offset = len(header) + 36 + len(offers) + len(padding)
    preauth = context(1, struct.pack("<HHH", 1, 32, 1) + bytes(range(32)))  # SHA-512
    encryption = context(2, struct.pack("<HHH", 2, 1, 2))  # AES-128-CCM and AES-128-GCM
    body = struct.pack("<HHHHI16sIHH", 36, len(dialects), security_mode, 0, 0x44,
                       bytes(range(16)), context_offset, 2, 0)
    message = header + body + offers + padding + preauth + encryption
    return len(message).to_bytes(4, "big") + message


def read_reply(port, request):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as peer, peer.makefile("rb") as reader:
        peer.sendall(request)
        frame = reader.read(4)
        if len(frame) != 4 or frame[0] != 0:
            raise RuntimeError(f"Expected a Direct TCP frame, got {frame.hex()}")
        size = int.from_bytes(frame, "big")
        response = reader.read(size)
        if len(response) != size or len(response) < 128:
            raise RuntimeError(f"Incomplete or unsuccessful NEGOTIATE response: {response.hex()}")
        return response


def check_reply(label, response, dialect, security, expected_credits):
    protocol, header_size, _, status, command, credits, flags = struct.unpack_from("<4sHHIHHI", response)
    message_id, = struct.unpack_from("<Q", response, 24)
    body_size, server_security, selected = struct.unpack_from("<HHH", response, 64)
    if (protocol, header_size, status, command, credits, flags, message_id, body_size, server_security, selected) != (
        SMB2, 64, 0, 0, expected_credits, 1, 0, 65, security, dialect
    ):
        raise RuntimeError(f"{label}: unexpected NEGOTIATE response: {response.hex()}")
    capabilities, transact, read, write = struct.unpack_from("<IIII", response, 88)
    token_length, = struct.unpack_from("<H", response, 122)
    print(f"  {label}: status=0x{status:08x} dialect=0x{selected:04x} security=0x{server_security:04x} "
          f"flags=0x{flags:08x} credits={credits} capabilities=0x{capabilities:08x} "
          f"io_limits={transact}/{read}/{write} token_length={token_length}")


def probe(label, command, dialect, security, expected_credits, work, share):
    log = work / "fixture.log"
    with log.open("wb") as output:
        server = subprocess.Popen([*command, "--addr", "127.0.0.1:0", "--dir", share],
                                  stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 10
            port = None
            while server.poll() is None and time.monotonic() < deadline:
                match = re.search(r"listening.*127\.0\.0\.1:(\d+)", log.read_text(encoding="utf-8"))
                if match:
                    port = int(match[1])
                    break
                time.sleep(0.05)
            if port is None:
                raise RuntimeError(f"{label} did not start: {log.read_text(encoding='utf-8')}")

            replies = []
            print(label)
            for profile, offers, request_security in PROFILES:
                response = read_reply(port, negotiate_request(offers, request_security))
                check_reply(profile, response, dialect, security, expected_credits)
                replies.append(response)
            return replies
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def without_server_guid(response):
    return response[:72] + bytes(16) + response[88:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=Path, help="path to the Release Smb.Host.dll")
    host = ["dotnet", str(parser.parse_args().host.resolve(strict=True)), "ntlm-auth"]
    with tempfile.TemporaryDirectory(prefix="smb-native-negotiate-") as directory:
        work = Path(directory)
        share = work / "share"
        share.mkdir()
        default_go, limited_go = build_go(work)
        for dialect, go, managed in ((0x0302, default_go, host),
                                     (0x0210, limited_go, [*host, "--dialect", "0210"])):
            go_replies = probe(f"Go maximum=0x{dialect:04x}", go, dialect, 1, 8191, work, share)
            signing_required = [*host, "--dialect", f"{dialect:04x}", "--require-signing"]
            for security, args in ((1, managed), (3, signing_required)):
                replies = probe(f"C# maximum=0x{dialect:04x} require_signing={security == 3}",
                                args, dialect, security, 32, work, share)
                for (profile, _, _), expected, actual in zip(PROFILES, go_replies, replies, strict=True):
                    # Both fixtures' credit grants were checked above. Normalize the managed settings here.
                    expected = bytearray(expected)
                    struct.pack_into("<H", expected, 14, 32)
                    struct.pack_into("<H", expected, 66, security)
                    if without_server_guid(expected) != without_server_guid(actual):
                        raise RuntimeError(f"{profile}: response bytes differ at maximum=0x{dialect:04x}, "
                                           f"security=0x{security:04x}\nGo: {expected.hex()}\nC#: {actual.hex()}")
    print("PASS 18 exchanges, 6 matched pairs and 6 required-signing controls")


if __name__ == "__main__":
    main()
