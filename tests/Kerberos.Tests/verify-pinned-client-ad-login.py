#!/usr/bin/env python3
"""Compare the pinned and managed keytab logins through a local TCP observer."""

import argparse
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import subprocess
import tempfile
import threading


TEST = "TestClient_SuccessfulLogin_AD_Without_PreAuth"
PROJECT = Path(__file__).resolve().parent


def replace_once(source, pattern, replacement):
    source, count = re.subn(pattern, replacement, source)
    if count != 1:
        raise ValueError(f"Expected one pinned fixture match for {pattern}")
    return source


def go_overlay(upstream, work, endpoint, realm, keytab):
    vectors = upstream / "test/testdata/test_vectors.go"
    source = replace_once(vectors.read_text(), r'(\bKEYTAB_TESTUSER3_USER_GOKRB5\s*=\s*)"[^"]+"',
                          lambda m: f'{m[1]}"{keytab.read_bytes().hex()}"')
    config = (
        f"[libdefaults]\n default_realm = {realm}\n noaddresses = true\n forwardable = true\n"
        " ticket_lifetime = 24h\n udp_preference_limit = 1\n"
        " default_tkt_enctypes = aes256-cts-hmac-sha1-96\n"
        " default_tgs_enctypes = aes256-cts-hmac-sha1-96\n"
        f"[realms]\n {realm} = {{\n  kdc = {endpoint}\n }}\n"
    )
    vectors_copy = work / vectors.name
    vectors_copy.write_text(replace_once(source, r'(\bKRB5_CONF_AD\s*=\s*)`[^`]*`',
                                         lambda m: f"{m[1]}`{config}`"))
    replacements = {str(vectors): str(vectors_copy)}
    if realm != "USER.GOKRB5":
        test = upstream / "client/client_ad_integration_test.go"
        test_copy = work / test.name
        test_copy.write_text(replace_once(test.read_text(), r'NewWithKeytab\("testuser3", "USER\.GOKRB5",',
                                          f'NewWithKeytab("testuser3", "{realm}",'))
        replacements[str(test)] = str(test_copy)
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    return overlay


def elements(data):
    while data:
        tag, length = data[:2]
        offset = 2
        if length >= 128:
            length_size = length & 127
            offset += length_size
            if not 1 <= length_size <= 4 or offset > len(data):
                raise ValueError("Invalid Kerberos DER length")
            length = int.from_bytes(data[2:offset], "big")
        end = offset + length
        if end > len(data):
            raise ValueError("Truncated Kerberos DER field")
        yield tag, data[offset:end]
        data = data[end:]


def as_fields(message, tag):
    [(actual, body)] = elements(message)
    if actual != tag:
        raise ValueError(f"Expected Kerberos tag {tag:#x}, received {actual:#x}")
    return dict(elements(dict(elements(body))[0x30]))


def integer(data):
    return int.from_bytes(dict(elements(data))[2], "big")


def read_frame(reader):
    length = reader.read(4)
    size = int.from_bytes(length, "big")
    if len(length) != 4 or not 0 < size <= 16 * 1024 * 1024:
        raise ValueError("Invalid KDC TCP frame length")
    body = reader.read(size)
    if len(body) != size:
        raise ValueError("Truncated KDC TCP frame")
    return length, body


class ObserveAs(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        length, request = read_frame(self.rfile)
        fields = as_fields(request, 0x6A)
        pa_types = []
        if 0xA3 in fields:
            entries = dict(elements(fields[0xA3]))[0x30]
            pa_types = [integer(dict(elements(entry))[0xA1]) for _, entry in elements(entries)]
        with socket.create_connection(self.server.kdc, timeout=10) as kdc, kdc.makefile("rb") as reader:
            kdc.sendall(length + request)
            length, reply = read_frame(reader)
        if reply[0] == 0x7E:
            result = f"KRB-ERROR {integer(as_fields(reply, 0x7E)[0xA6])}"
        else:
            as_fields(reply, 0x6B)
            result = "AS-REP"
        self.server.exchanges.append((pa_types, result))
        self.wfile.write(length + reply)


def check_exchanges(label, exchanges):
    for index, (pa_types, result) in enumerate(exchanges, start=1):
        print(f"{label} AS-REQ {index} PA types {pa_types} -> {result}", flush=True)
    results = [result for _, result in exchanges]
    timestamps = [2 in pa_types for pa_types, _ in exchanges]
    if any(136 in pa_types for pa_types, _ in exchanges):
        raise ValueError(f"{label} sent PA-FX-FAST")
    if (results, timestamps) not in [
        (["AS-REP"], [False]),
        (["KRB-ERROR 25", "AS-REP"], [False, True]),
    ]:
        raise ValueError(f"{label} sent an unexpected AS sequence")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path, help="path to the pinned gokrb5 v8 module")
    parser.add_argument("endpoint", help="loopback KDC endpoint, 127.0.0.1:port")
    parser.add_argument("realm", help="uppercase AD realm")
    parser.add_argument("keytab", type=Path, help="keytab for the disposable testuser3 account")
    parser.add_argument("--require-initial-reply", action="store_true", help="require an AS-REP on the first request")
    args = parser.parse_args()
    endpoint = re.fullmatch(r"127\.0\.0\.1:([0-9]+)", args.endpoint)
    if not endpoint or not 1 <= int(endpoint[1]) <= 65535 or not re.fullmatch(r"[A-Z0-9.-]+", args.realm):
        parser.error("supply a loopback KDC endpoint and an uppercase AD realm")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="smb-client-ad-login.") as directory, \
            socketserver.TCPServer(("127.0.0.1", 0), ObserveAs) as observer:
        work = Path(directory)
        observer.kdc = ("127.0.0.1", int(endpoint[1]))
        observer.exchanges = []
        proxy = f"127.0.0.1:{observer.server_address[1]}"
        overlay = go_overlay(args.upstream.resolve(), work, proxy, args.realm, args.keytab)
        worker = threading.Thread(target=observer.serve_forever, daemon=True)
        worker.start()
        try:
            subprocess.run(["go", "-C", str(args.upstream), "test", "-mod=readonly", "-overlay", str(overlay),
                            "-count=1", "-timeout=30s", "-v", "-run", f"^{TEST}$", "./client"],
                           env={**os.environ, "TESTAD": "1", "GOCACHE": str(work / "go-cache")}, check=True, timeout=120)
            go_results = check_exchanges("Go", observer.exchanges)
            observer.exchanges.clear()
            subprocess.run(["dotnet", "run", "--project", str(PROJECT), "--configuration", "Release"],
                           env={**os.environ, "KERBEROS_TEST_CLIENT_AD_TCP": proxy,
                                "KERBEROS_TEST_CLIENT_AD_REALM": args.realm,
                                "KERBEROS_TEST_CLIENT_AD_KEYTAB": str(args.keytab.resolve())},
                           check=True, timeout=120)
            managed_results = check_exchanges("Managed", observer.exchanges)
            if go_results != managed_results:
                raise ValueError("Go and managed clients received different KDC replies")
            if args.require_initial_reply and go_results != ["AS-REP"]:
                raise ValueError("The AD fixture did not issue an initial AS-REP")
            detail = "initial AS-REP without a challenge" if len(go_results) == 1 else "challenge and encrypted-timestamp retry"
            print(f"{args.realm}: Go and managed login succeeded; both received {detail}.")
        finally:
            observer.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
