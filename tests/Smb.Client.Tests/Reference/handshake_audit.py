"""Inspect normal handshakes from the disposable loopback NTLM matrix."""

from functools import cache
import hashlib
import hmac
import struct
import subprocess

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.cmac import CMAC

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import ARC4


def u16(packet, offset):
    return struct.unpack_from("<H", packet, offset)[0]


def u32(packet, offset):
    return struct.unpack_from("<I", packet, offset)[0]


def hex16(value):
    return f"0x{value:04x}"


def contexts(packet, count, offset):
    result = []
    for _ in range(count):
        kind, length = struct.unpack_from("<HH", packet, offset)
        data = packet[offset + 8:offset + 8 + length]
        entry = {"type": hex16(kind), "length": length}
        if kind in (1, 2, 8):
            algorithm_offset = 4 if kind == 1 else 2
            entry["algorithms"] = [hex16(u16(data, algorithm_offset + index * 2))
                                   for index in range(u16(data, 0))]
            if kind == 1:
                entry["salt_size"] = u16(data, 2)
        result.append(entry)
        offset += (8 + length + 7) & ~7
    return result


def security_buffer(packet, offset):
    start, length = struct.unpack_from("<HH", packet, offset)
    if start + length > len(packet):
        raise ValueError("Security buffer extends past the end of the fixture frame")
    return packet[start:start + length]


def final_token_fields(token):
    # Both fixture encodings are NegTokenResp sequences with short-form DER lengths.
    if len(token) < 4 or token[0] != 0xa1 or token[2] != 0x30 or token[1] != len(token) - 2 or token[3] != len(token) - 4:
        raise ValueError("Expected a short-form fixture NegTokenResp")
    fields = []
    offset = 4
    while offset + 2 <= len(token):
        tag, size = token[offset:offset + 2]
        fields.append(f"0x{tag:02x}")
        offset += 2 + size
    if offset != len(token) or token[4:9] != b"\xa0\x03\x0a\x01\x00":
        raise ValueError("Expected a complete fixture NegTokenResp with accept-completed state")
    return fields


@cache
def fixture_response_key():
    nt_hash = subprocess.check_output(["openssl", "dgst", "-provider", "legacy", "-md4", "-binary"],
                                      input="secret".encode("utf-16-le"), timeout=10)
    return hmac.digest(nt_hash, "ALICEWORKGROUP".encode("utf-16-le"), "md5")


def fixture_session_key(challenge, authenticate):
    marker = b"NTLMSSP\0"
    challenge = challenge[challenge.index(marker):]
    authenticate = authenticate[authenticate.index(marker):]

    def field(offset):
        size, _, start = struct.unpack_from("<HHI", authenticate, offset)
        return authenticate[start:start + size]

    if (u32(challenge, 8), u32(authenticate, 8), field(28).decode("utf-16-le").upper(),
            field(36).decode("utf-16-le").upper()) != (2, 3, "WORKGROUP", "ALICE"):
        raise ValueError("Expected the matrix's NTLMv2 fixture account")
    nt_response = field(20)
    key = fixture_response_key()
    proof = hmac.digest(key, challenge[24:32] + nt_response[16:], "md5")
    if not hmac.compare_digest(proof, nt_response[:16]):
        raise ValueError("Fixture NTLMv2 proof did not verify")
    session_base = hmac.digest(key, proof, "md5")
    if u32(authenticate, 60) & 0x40000000:
        encrypted_key = field(52)
        if len(encrypted_key) != 16:
            raise ValueError("Expected a 16-byte NTLMv2 encrypted session key")
        return Cipher(ARC4(session_base), mode=None).decryptor().update(encrypted_key)
    return session_base


def kdf(session_key, label, context):
    # The first zero terminates the label. The second is the counter-mode separator.
    return hmac.digest(session_key, b"\0\0\0\1" + label + b"\0\0" + context + b"\0\0\0\x80", "sha256")[:16]


def matching_signatures(packet, session_key, legacy_key, modern_key):
    if not u32(packet, 16) & 8:
        return []
    signature = packet[48:64]
    message = packet[:48] + bytes(16) + packet[64:]
    matches = []
    if hmac.compare_digest(signature, hmac.digest(session_key, message, "sha256")[:16]):
        matches.append("HMAC-SHA256")
    for label, key in (("SMB 3.0 AES-CMAC", legacy_key), ("SMB 3.1.1 AES-CMAC", modern_key)):
        if key is not None:
            mac = CMAC(algorithms.AES(key))
            mac.update(message)
            if hmac.compare_digest(signature, mac.finalize()):
                matches.append(label)
    return matches


def matching_ccm_keys(frame, session_key, preauth, direction):
    client = direction == "request"
    legacy_context = b"ServerIn \0" if client else b"ServerOut\0"
    modern_label = b"SMBC2SCipherKey" if client else b"SMBS2CCipherKey"
    matches = []
    for dialect, key in (("SMB 3.0", kdf(session_key, b"SMB2AESCCM", legacy_context)),
                         ("SMB 3.1.1", kdf(session_key, modern_label, preauth))):
        try:
            inner = AESCCM(key, tag_length=16).decrypt(frame[20:31], frame[52:] + frame[4:20], frame[20:52])
        except InvalidTag:
            continue
        if not inner.startswith(b"\xfeSMB") or u16(inner, 12) != 3:
            raise ValueError("Expected the encrypted fixture TREE_CONNECT")
        matches.append(dialect)
    return matches


class HandshakeAudit:
    def __init__(self, dialect):
        self.dialect = dialect
        self.frames = {"request": [], "response": []}

    def observe(self, direction, frame):
        # Keep NEGOTIATE, two SESSION_SETUP frames and the first following frame per direction.
        if len(self.frames[direction]) < 4:
            self.frames[direction].append(frame)

    def summarize(self):
        try:
            return self.summarize_handshake()
        except (ValueError, struct.error) as error:
            return {"error": str(error)}

    def summarize_handshake(self):
        if any(len(frames) < 3 for frames in self.frames.values()):
            raise ValueError("Connection closed before completing the fixture handshake")
        request, initial, authenticate, *after_requests = self.frames["request"]
        response, challenge, complete, *after_responses = self.frames["response"]
        if ([u16(frame, 12) for frame in (request, response, initial, challenge, authenticate, complete)] !=
                [0, 0, 1, 1, 1, 1] or u32(response, 8) != 0 or u16(response, 68) != self.dialect or
                u32(challenge, 8) != 0xc0000016 or u32(complete, 8) != 0):
            raise ValueError("Expected a successful normal two-leg server SESSION_SETUP")
        session_key = fixture_session_key(security_buffer(challenge, 68), security_buffer(authenticate, 76))
        legacy_key = kdf(session_key, b"SMB2AESCMAC", b"SmbSign\0")
        preauth = bytes(64)
        modern_key = None
        request_contexts = []
        response_contexts = []
        if self.dialect == 0x0311:
            for frame in (request, response, initial, challenge, authenticate):
                preauth = hashlib.sha512(preauth + frame).digest()
            modern_key = kdf(session_key, b"SMBSigningKey", preauth)
            request_contexts = contexts(request, u16(request, 96), u32(request, 92))
            response_contexts = contexts(response, u16(response, 70), u32(response, 124))

        def protection(frame):
            return matching_signatures(frame, session_key, legacy_key, modern_key)

        final_token = security_buffer(complete, 68)
        result = {
            "negotiate_request_capabilities": f"0x{u32(request, 72):08x}",
            "negotiate_response_token_size": u16(response, 122),
            "negotiate_request_contexts": request_contexts,
            "negotiate_response_contexts": response_contexts,
            "setup_request_modes": [hex16(frame[67]) for frame in (initial, authenticate)],
            "setup_request_capabilities": [f"0x{u32(frame, 68):08x}" for frame in (initial, authenticate)],
            "challenge_session_flags": hex16(u16(challenge, 66)),
            "final_token_size": len(final_token),
            "final_token_fields": final_token_fields(final_token),
            "final_setup_signatures": protection(complete),
        }
        for direction, following in (("request", after_requests), ("response", after_responses)):
            if not following:
                continue
            frame = following[0]
            if frame.startswith(b"\xfdSMB"):
                if self.dialect != 0x0311 or not any(c["type"] == "0x0002" and c["algorithms"] == ["0x0001"]
                                                     for c in response_contexts):
                    raise ValueError("Expected an SMB 3.1.1 AES-128-CCM fixture transform")
                result[f"tree_{direction}_ccm_keys"] = matching_ccm_keys(frame, session_key, preauth, direction)
            elif frame.startswith(b"\xfeSMB") and u16(frame, 12) == 3:
                result[f"tree_{direction}_signatures"] = protection(frame)
        return result
