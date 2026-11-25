#!/usr/bin/env python3
"""Forward Direct TCP and report SMB command metadata for a disposable fixture."""

import argparse
import asyncio
import struct
from collections import Counter

COMMANDS = (
    "NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT",
    "CREATE", "CLOSE", "FLUSH", "READ", "WRITE", "LOCK", "IOCTL", "CANCEL",
    "ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO",
)
KERBEROS_OIDS = (b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02",
                 b"\x06\x09\x2a\x86\x48\x82\xf7\x12\x01\x02\x02")


def describe_token(token):
    ntlm = token.find(b"NTLMSSP\x00")
    if ntlm >= 0 and len(token) >= ntlm + 12:
        message_type, = struct.unpack_from("<I", token, ntlm + 8)
        description = f" token=NTLMSSP-{message_type}"
        flags_offset = {1: 12, 2: 20, 3: 60}.get(message_type)
        if flags_offset is not None and len(token) >= ntlm + flags_offset + 4:
            flags, = struct.unpack_from("<I", token, ntlm + flags_offset)
            description += f" ntlm-flags=0x{flags:08x}"
        return description
    for oid in KERBEROS_OIDS:
        if oid + b"\x01\x00\x6e" in token:
            return " token=Kerberos-AP-REQ"
        if oid + b"\x02\x00\x6f" in token:
            return " token=Kerberos-AP-REP"
    return ""


def observe(frame, direction, counts):
    if frame.startswith(b"\xfdSMB"):
        counts[direction, "ENCRYPTED_TRANSFORM"] += 1
        return
    pos = 0
    while frame[pos:pos + 4] == b"\xfeSMB" and len(frame) >= pos + 64:
        status, command, _, flags, next_command = struct.unpack_from("<IHHII", frame, pos + 8)
        body = frame[pos + 64:pos + next_command if next_command else len(frame)]
        description = COMMANDS[command] if command < len(COMMANDS) else str(command)
        description += f" signed={bool(flags & 8)}"
        if direction == "response":
            description += f" status=0x{status:08x}"
        if command == 0 and direction == "request" and len(body) >= 36:
            offer_count, mode = struct.unpack_from("<HH", body, 2)
            if offer_count <= (len(body) - 36) // 2:
                offers = struct.unpack_from(f"<{offer_count}H", body, 36)
                description += f" offers={','.join(f'0x{offer:04x}' for offer in offers)} security=0x{mode:04x}"
        if command == 0 and direction == "response" and status == 0 and len(body) >= 28:
            mode, dialect = struct.unpack_from("<HH", body, 2)
            capabilities, = struct.unpack_from("<I", body, 24)
            description += f" dialect=0x{dialect:04x} security=0x{mode:04x} caps=0x{capabilities:08x}"
            if dialect == 0x0311 and len(body) >= 64:
                contexts, = struct.unpack_from("<H", body, 6)
                offset, = struct.unpack_from("<I", body, 60)
                offset -= 64
                for _ in range(contexts):
                    if offset < 64 or offset + 8 > len(body):
                        break
                    kind, length = struct.unpack_from("<HH", body, offset)
                    if kind == 2 and length >= 4 and offset + 8 + length <= len(body):
                        cipher, = struct.unpack_from("<H", body, offset + 10)
                        description += f" cipher=0x{cipher:04x}"
                        break
                    offset += (8 + length + 7) & ~7
        if command == 1 and direction == "request" and len(body) >= 24:
            start, length = struct.unpack_from("<HH", body, 12)
            if start >= 64:
                description += describe_token(body[start - 64:start - 64 + length])
        if command == 1 and direction == "response" and status in (0, 0xC0000016) and len(body) >= 8:
            session_flags, start, length = struct.unpack_from("<HHH", body, 2)
            if status == 0:
                description += f" session_flags=0x{session_flags:04x}"
            if start >= 64:
                description += describe_token(body[start - 64:start - 64 + length])
        counts[direction, description] += 1
        if next_command < 64:
            break
        pos += next_command


async def proxy(client_in, client_out, host, port, label=None):
    counts = Counter()

    async def forward(reader, writer, direction):
        try:
            while True:
                header = await reader.readexactly(4)
                frame = await reader.readexactly(int.from_bytes(header[1:], "big"))
                observe(frame, direction, counts)
                writer.write(header + frame)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    try:
        server_in, server_out = await asyncio.open_connection(host, port)
        await asyncio.gather(forward(client_in, server_out, "request"),
                             forward(server_in, client_out, "response"))
    finally:
        client_out.close()
        if label is not None and counts:
            print(label, flush=True)
            for (direction, description), count in counts.items():
                print(f"  {count:3} {direction:8} {description}", flush=True)
    return counts


async def main(routes):
    listeners = []
    for route in routes:
        local, host, remote = route.split(":")

        def handle(reader, writer, host=host, remote=int(remote), label=route):
            return proxy(reader, writer, host, remote, label)

        listeners.append(await asyncio.start_server(handle, "0.0.0.0", int(local)))
    await asyncio.gather(*(listener.serve_forever() for listener in listeners))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("routes", metavar="LISTEN:TARGET:PORT", nargs="+")
    asyncio.run(main(parser.parse_args().routes))
