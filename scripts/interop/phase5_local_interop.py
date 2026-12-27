#!/usr/bin/env python3
"""Local Phase 5 interoperability checks for Rivulet.

This is a development-only oracle. It uses only the Python standard library
and the local OpenSSL command-line tool to independently exercise Rivulet's
SRT and TURN-over-TCP wire protocols over loopback. It never launches a
browser and never contacts a remote host.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parents[2]
STUN_COOKIE = 0x2112A442
STUN_COOKIE_BYTES = struct.pack(">I", STUN_COOKIE)
STUN_FINGERPRINT_XOR = 0x5354554E

ATTR_USERNAME = 0x0006
ATTR_MESSAGE_INTEGRITY = 0x0008
ATTR_ERROR_CODE = 0x0009
ATTR_CHANNEL_NUMBER = 0x000C
ATTR_XOR_PEER_ADDRESS = 0x0012
ATTR_DATA = 0x0013
ATTR_REALM = 0x0014
ATTR_NONCE = 0x0015
ATTR_XOR_RELAYED_ADDRESS = 0x0016
ATTR_REQUESTED_TRANSPORT = 0x0019
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_FINGERPRINT = 0x8028

METHOD_ALLOCATE = 0x003
METHOD_SEND = 0x006
METHOD_DATA = 0x007
METHOD_CREATE_PERMISSION = 0x008
METHOD_CHANNEL_BIND = 0x009

CLASS_REQUEST = 0
CLASS_INDICATION = 1

MAGIC_COOKIE = STUN_COOKIE


def fail(message: str) -> None:
    raise RuntimeError(message)


def free_port(sock_type: int) -> int:
    sock = socket.socket(socket.AF_INET, sock_type)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def free_udp_range(count: int) -> int:
    for start in range(52000, 59000, count):
        sockets: list[socket.socket] = []
        try:
            for port in range(start, start + count):
                candidate = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    candidate.bind(("127.0.0.1", port))
                except OSError:
                    candidate.close()
                    break
                sockets.append(candidate)
            if len(sockets) == count:
                return start
        finally:
            for candidate in sockets:
                candidate.close()
    fail("could not reserve a contiguous loopback UDP relay range")
    raise AssertionError


def run_openssl(args: list[str], payload: bytes) -> bytes:
    openssl = shutil.which("openssl")
    if openssl is None:
        fail("openssl is required for the independent SRT AES oracle")
    proc = subprocess.run(
        [openssl, "enc", *args, "-nosalt", "-nopad"],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        fail(
            "openssl failed: "
            + proc.stderr.decode("utf-8", errors="replace").strip()
        )
    return proc.stdout


def aes_ecb_encrypt(key: bytes, block: bytes) -> bytes:
    if len(block) != 16:
        fail("AES-ECB block must be 16 bytes")
    cipher = "aes-128-ecb" if len(key) == 16 else "aes-256-ecb"
    return run_openssl([f"-{cipher}", "-K", key.hex()], block)


def aes_ecb_decrypt(key: bytes, block: bytes) -> bytes:
    if len(block) != 16:
        fail("AES-ECB block must be 16 bytes")
    cipher = "aes-128-ecb" if len(key) == 16 else "aes-256-ecb"
    return run_openssl([f"-{cipher}", "-d", "-K", key.hex()], block)


def aes_ctr_xor(
    key: bytes,
    iv: bytes,
    payload: bytes,
) -> bytes:
    cipher = "aes-128-ctr" if len(key) == 16 else "aes-256-ctr"
    return run_openssl(
        [f"-{cipher}", "-K", key.hex(), "-iv", iv.hex()],
        payload,
    )


def aes_key_wrap(kek: bytes, plaintext: bytes) -> bytes:
    if len(plaintext) < 16 or len(plaintext) % 8 != 0:
        fail("RFC 3394 plaintext must be at least 16 bytes and 8-byte aligned")
    block_count = len(plaintext) // 8
    blocks = [plaintext[index * 8 : (index + 1) * 8] for index in range(block_count)]
    integrity = b"\xa6" * 8
    for round_index in range(6):
        for index in range(block_count):
            encrypted = aes_ecb_encrypt(kek, integrity + blocks[index])
            t = round_index * block_count + index + 1
            integrity = bytes(
                left ^ right
                for left, right in zip(
                    encrypted[:8],
                    struct.pack(">Q", t),
                )
            )
            blocks[index] = encrypted[8:]
    return integrity + b"".join(blocks)


def aes_key_unwrap(kek: bytes, ciphertext: bytes) -> bytes:
    if len(ciphertext) < 24 or len(ciphertext) % 8 != 0:
        fail("RFC 3394 ciphertext must be at least 24 bytes and 8-byte aligned")
    block_count = (len(ciphertext) - 8) // 8
    integrity = ciphertext[:8]
    blocks = [
        ciphertext[8 + index * 8 : 16 + index * 8]
        for index in range(block_count)
    ]
    for round_index in range(5, -1, -1):
        for index in range(block_count - 1, -1, -1):
            t = round_index * block_count + index + 1
            adjusted = bytes(
                left ^ right
                for left, right in zip(
                    integrity,
                    struct.pack(">Q", t),
                )
            )
            decrypted = aes_ecb_decrypt(kek, adjusted + blocks[index])
            integrity = decrypted[:8]
            blocks[index] = decrypted[8:]
    if integrity != b"\xa6" * 8:
        fail("SRT KM key unwrap integrity failed")
    return b"".join(blocks)


def srt_kek(passphrase: str, salt: bytes, key_length: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha1",
        passphrase.encode("utf-8"),
        salt[-8:],
        2048,
        dklen=key_length,
    )


def srt_encode_km(
    passphrase: str,
    key: bytes,
    salt: bytes,
) -> bytes:
    key_length = len(key)
    if key_length not in (16, 32) or len(salt) != 16:
        fail("invalid SRT key material size")
    header = bytearray(16)
    header[0] = (1 << 4) | 2  # KM version 1, packet type 2
    struct.pack_into(">H", header, 1, 0x2029)
    header[3] = 0x01  # even key only
    header[8] = 2  # AES-CTR
    header[9] = 0  # no authentication
    header[10] = 2  # MPEG-TS over SRT
    header[14] = 4  # 16-byte salt
    header[15] = key_length // 4
    wrapped = aes_key_wrap(srt_kek(passphrase, salt, key_length), key)
    return bytes(header) + salt + wrapped


def srt_decode_km(
    passphrase: str,
    message: bytes,
) -> tuple[bytes, bytes, int]:
    if len(message) < 56:
        fail("SRT KM message is truncated")
    if message[0] != 0x12 or message[1:3] != b"\x20\x29":
        fail("SRT KM header is invalid")
    if message[8] != 2 or message[9] != 0 or message[10] != 2:
        fail("SRT KM cipher or stream encapsulation is unsupported")
    if message[14] != 4 or message[15] not in (4, 8):
        fail("SRT KM key/salt length is invalid")
    key_length = message[15] * 4
    salt = message[16:32]
    wrapped_length = key_length + 8
    if len(message) != 16 + 16 + wrapped_length:
        fail("SRT KM message length mismatch")
    key = aes_key_unwrap(
        srt_kek(passphrase, salt, key_length),
        message[32:],
    )
    return key, salt, key_length


def srt_ctr_iv(salt: bytes, sequence: int) -> bytes:
    if len(salt) != 16:
        fail("SRT salt must be 16 bytes")
    counter = bytearray(16)
    struct.pack_into(">I", counter, 10, sequence & 0x7FFFFFFF)
    for index in range(14):
        counter[index] ^= salt[index]
    return bytes(counter)


def srt_encrypt_payload(
    key: bytes,
    salt: bytes,
    sequence: int,
    plaintext: bytes,
) -> bytes:
    return aes_ctr_xor(key, srt_ctr_iv(salt, sequence), plaintext)


def srt_decrypt_payload(
    key: bytes,
    salt: bytes,
    sequence: int,
    ciphertext: bytes,
) -> bytes:
    return aes_ctr_xor(key, srt_ctr_iv(salt, sequence), ciphertext)


def stun_type(cls: int, method: int) -> int:
    encoded_method = (
        (method & 0x000F)
        | ((method & 0x0070) << 1)
        | ((method & 0x0F80) << 2)
    )
    encoded_class = ((cls & 1) << 4) | ((cls & 2) << 7)
    return encoded_method | encoded_class


def stun_attr(attribute_type: int, value: bytes) -> bytes:
    padding = (-len(value)) % 4
    return (
        struct.pack(">HH", attribute_type, len(value))
        + value
        + (b"\x00" * padding)
    )


def stun_build(
    raw_type: int,
    transaction_id: bytes,
    attrs: list[bytes],
    key: bytes | None = None,
) -> bytes:
    if len(transaction_id) != 12:
        fail("STUN transaction id must be 12 bytes")
    body = b"".join(attrs)
    if key is not None:
        adjusted_length = len(body) + 24
        header = (
            struct.pack(">HHI", raw_type, adjusted_length, MAGIC_COOKIE)
            + transaction_id
        )
        digest = hmac.new(key, header + body, hashlib.sha1).digest()
        body += stun_attr(ATTR_MESSAGE_INTEGRITY, digest)
    header = (
        struct.pack(">HHI", raw_type, len(body), MAGIC_COOKIE)
        + transaction_id
    )
    return header + body


def parse_stun_attributes(message: bytes) -> list[tuple[int, bytes, int]]:
    if len(message) < 20:
        fail("STUN message is truncated")
    declared_length = struct.unpack(">H", message[2:4])[0]
    if len(message) != 20 + declared_length or declared_length % 4 != 0:
        fail("STUN message length is invalid")
    if message[4:8] != STUN_COOKIE_BYTES:
        fail("STUN magic cookie is invalid")
    attrs: list[tuple[int, bytes, int]] = []
    cursor = 20
    while cursor < len(message):
        if cursor + 4 > len(message):
            fail("STUN attribute header is truncated")
        attr_type, length = struct.unpack(">HH", message[cursor : cursor + 4])
        padded = (length + 3) & ~3
        if cursor + 4 + padded > len(message):
            fail("STUN attribute value is truncated")
        value = message[cursor + 4 : cursor + 4 + length]
        attrs.append((attr_type, value, cursor))
        cursor += 4 + padded
    return attrs


def stun_attr_value(
    attrs: list[tuple[int, bytes, int]],
    attribute_type: int,
) -> bytes:
    for current_type, value, _ in attrs:
        if current_type == attribute_type:
            return value
    fail(f"missing STUN attribute 0x{attribute_type:04x}")
    raise AssertionError


def verify_stun_security(
    message: bytes,
    key: bytes | None,
    require_integrity: bool,
) -> None:
    attrs = parse_stun_attributes(message)
    integrity_offset: int | None = None
    fingerprint_offset: int | None = None
    integrity_value = b""
    fingerprint_value = b""
    for attr_type, value, offset in attrs:
        if attr_type == ATTR_MESSAGE_INTEGRITY:
            integrity_offset = offset
            integrity_value = value
        elif attr_type == ATTR_FINGERPRINT:
            fingerprint_offset = offset
            fingerprint_value = value
    if require_integrity or integrity_offset is not None:
        if key is None or integrity_offset is None or len(integrity_value) != 20:
            fail("missing or invalid STUN MESSAGE-INTEGRITY")
        adjusted_length = integrity_offset - 20 + 24
        digest = hmac.new(
            key,
            message[:2]
            + struct.pack(">H", adjusted_length)
            + message[4:integrity_offset],
            hashlib.sha1,
        ).digest()
        if not hmac.compare_digest(digest, integrity_value):
            fail("STUN MESSAGE-INTEGRITY verification failed")
    if fingerprint_offset is None or len(fingerprint_value) != 4:
        fail("missing STUN FINGERPRINT")
    if fingerprint_offset + 8 != len(message):
        fail("STUN FINGERPRINT must be the final attribute")
    crc = (zlib_crc32(message[:fingerprint_offset]) ^ STUN_FINGERPRINT_XOR)
    stored = struct.unpack(">I", fingerprint_value)[0]
    if crc != stored:
        fail("STUN FINGERPRINT verification failed")


def zlib_crc32(data: bytes) -> int:
    import zlib

    return zlib.crc32(data) & 0xFFFFFFFF


def stun_error_code(attrs: list[tuple[int, bytes, int]]) -> int | None:
    for attr_type, value, _ in attrs:
        if attr_type == ATTR_ERROR_CODE and len(value) >= 4:
            return value[2] * 100 + value[3]
    return None


def stun_xor_address(
    attribute_type: int,
    address: tuple[str, int],
    transaction_id: bytes,
) -> bytes:
    host, port = address
    if ":" in host:
        fail("the Python TURN oracle currently uses IPv4 peers only")
    ip_bytes = socket.inet_aton(host)
    port_xor = port ^ (MAGIC_COOKIE >> 16)
    cookie_bytes = STUN_COOKIE_BYTES
    _ = transaction_id
    ip_xor = bytes(left ^ right for left, right in zip(ip_bytes, cookie_bytes))
    value = b"\x00\x01" + struct.pack(">H", port_xor) + ip_xor
    return stun_attr(attribute_type, value)


def stun_parse_xor_address(
    value: bytes,
    transaction_id: bytes,
) -> tuple[str, int]:
    _ = transaction_id
    if len(value) == 8 and value[0:2] == b"\x00\x01":
        port = struct.unpack(">H", value[2:4])[0] ^ 0x2112
        ip_bytes = bytes(
            left ^ right for left, right in zip(value[4:8], STUN_COOKIE_BYTES)
        )
        return socket.inet_ntoa(ip_bytes), port
    if len(value) == 20 and value[0:2] == b"\x00\x02":
        port = struct.unpack(">H", value[2:4])[0] ^ 0x2112
        mask = STUN_COOKIE_BYTES + transaction_id
        ip_bytes = bytes(left ^ right for left, right in zip(value[4:20], mask))
        return socket.inet_ntop(socket.AF_INET6, ip_bytes), port
    fail("invalid STUN XOR address")
    raise AssertionError


def long_term_key(username: str, realm: str, password: str) -> bytes:
    return hashlib.md5(
        f"{username}:{realm}:{password}".encode("utf-8"),
        usedforsecurity=False,
    ).digest()


def recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            fail("unexpected EOF on TCP socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_turn_frame(sock: socket.socket) -> bytes:
    prefix = recv_exact(sock, 4)
    first = prefix[0]
    if (first & 0xC0) == 0:
        length = struct.unpack(">H", prefix[2:4])[0]
        rest = recv_exact(sock, 16 + length)
        return prefix + rest
    if (first & 0xC0) == 0x40:
        length = struct.unpack(">H", prefix[2:4])[0]
        padded = (length + 3) & ~3
        rest = recv_exact(sock, padded)
        return prefix + rest
    fail(f"unexpected TURN TCP frame prefix 0x{first:02x}")
    raise AssertionError


def parse_channel_data(frame: bytes) -> tuple[int, bytes]:
    if len(frame) < 4:
        fail("ChannelData is truncated")
    channel, length = struct.unpack(">HH", frame[:4])
    return channel, frame[4 : 4 + length]


def srt_pad4(data: bytes) -> bytes:
    return data + (b"\x00" * ((-len(data)) % 4))


def srt_capabilities(
    version: int,
    flags: int,
    receive_delay_ms: int = 120,
    send_delay_ms: int = 120,
) -> bytes:
    return struct.pack(
        ">IIHH",
        version,
        flags,
        receive_delay_ms,
        send_delay_ms,
    )


def srt_encode_stream_id(text: str) -> bytes:
    raw = text.encode("utf-8")
    if not raw or len(raw) > 512:
        fail("SRT stream ID must be between 1 and 512 UTF-8 bytes")
    padded = raw + (b"\x00" * ((-len(raw)) % 4))
    return b"".join(
        padded[index : index + 4][::-1]
        for index in range(0, len(padded), 4)
    )


def srt_handshake_packet(
    version: int,
    encryption: int,
    extension_field: int,
    initial_sequence: int,
    mtu: int,
    flow_window: int,
    handshake_type: int,
    socket_id: int,
    syn_cookie: int,
    peer_address: tuple[int, int, int, int],
    extensions: list[tuple[int, bytes]],
    timestamp: int = 0,
    destination_socket_id: int = 0,
) -> bytes:
    cif = struct.pack(
        ">IIIIIIII",
        version,
        (encryption << 16) | extension_field,
        initial_sequence,
        mtu,
        flow_window,
        handshake_type,
        socket_id,
        syn_cookie,
    )
    cif += struct.pack(">4I", *peer_address)
    for extension_type, content in extensions:
        if len(content) % 4 != 0 or len(content) == 0:
            fail("SRT handshake extension must be a non-empty multiple of 4")
        cif += struct.pack(">HH", extension_type, len(content) // 4)
        cif += content
    header = struct.pack(
        ">IIII",
        0x80000000,
        0,
        timestamp & 0xFFFFFFFF,
        destination_socket_id,
    )
    return header + cif


def srt_parse_packet(packet: bytes) -> dict:
    if len(packet) < 16:
        fail("SRT packet is truncated")
    first, second, timestamp, destination = struct.unpack(
        ">IIII",
        packet[:16],
    )
    if first & 0x80000000:
        return {
            "kind": "control",
            "control_type": (first >> 16) & 0x7FFF,
            "subtype": first & 0xFFFF,
            "type_specific_info": second,
            "timestamp": timestamp,
            "destination": destination,
            "payload": packet[16:],
        }
    return {
        "kind": "data",
        "sequence": first & 0x7FFFFFFF,
        "position": (second >> 30) & 0x03,
        "ordered": (second & 0x20000000) != 0,
        "encryption": (second >> 27) & 0x03,
        "retransmitted": (second & 0x04000000) != 0,
        "message_number": second & 0x03FFFFFF,
        "timestamp": timestamp,
        "destination": destination,
        "payload": packet[16:],
    }


def srt_parse_handshake(payload: bytes) -> dict:
    if len(payload) < 48:
        fail("SRT handshake CIF is truncated")
    (
        version,
        combined,
        initial_sequence,
        mtu,
        flow_window,
        handshake_type,
        socket_id,
        syn_cookie,
    ) = struct.unpack(">IIIIIIII", payload[:32])
    peer_address = struct.unpack(">4I", payload[32:48])
    extensions: list[tuple[int, bytes]] = []
    cursor = 48
    while cursor < len(payload):
        if cursor + 4 > len(payload):
            fail("SRT handshake extension header is truncated")
        extension_type, blocks = struct.unpack(
            ">HH",
            payload[cursor : cursor + 4],
        )
        cursor += 4
        content_length = blocks * 4
        if cursor + content_length > len(payload):
            fail("SRT handshake extension content is truncated")
        extensions.append(
            (extension_type, payload[cursor : cursor + content_length])
        )
        cursor += content_length
    return {
        "version": version,
        "encryption": combined >> 16,
        "extension_field": combined & 0xFFFF,
        "initial_sequence": initial_sequence,
        "mtu": mtu,
        "flow_window": flow_window,
        "handshake_type": handshake_type,
        "socket_id": socket_id,
        "syn_cookie": syn_cookie,
        "peer_address": peer_address,
        "extensions": extensions,
    }


def srt_extension(handshake: dict, extension_type: int) -> bytes | None:
    for current_type, content in handshake["extensions"]:
        if current_type == extension_type:
            return content
    return None


class SrtClient:
    def __init__(
        self,
        server: tuple[str, int],
        stream_id: str,
        cipher: str,
        passphrase: str,
        initial_sequence: int = 100,
        caller_socket_id: int | None = None,
    ) -> None:
        self.server = server
        self.stream_id = stream_id
        self.cipher = cipher
        self.passphrase = passphrase
        self.initial_sequence = initial_sequence
        self.next_sequence = initial_sequence
        self.caller_socket_id = (
            caller_socket_id
            if caller_socket_id is not None
            else (secrets.randbits(31) or 1)
        )
        self.cipher_code = {"none": 0, "aes_128": 2, "aes_256": 4}[cipher]
        self.key_length = {"none": 0, "aes_128": 16, "aes_256": 32}[cipher]
        self.tx_key = os.urandom(self.key_length) if self.key_length else b""
        self.tx_salt = os.urandom(16) if self.key_length else b""
        self.rx_key = b""
        self.rx_salt = b""
        self.listener_socket_id = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(3.0)

    def close(self) -> None:
        self.sock.close()

    def _send_and_receive(self, packet: bytes) -> bytes:
        self.sock.sendto(packet, self.server)
        while True:
            data, _ = self.sock.recvfrom(65535)
            if data:
                return data

    def complete_handshake(
        self,
        receiver_delay_ms: int = 120,
        sender_delay_ms: int = 120,
    ) -> dict:
        induction = srt_handshake_packet(
            version=4,
            encryption=0,
            extension_field=2,
            initial_sequence=self.initial_sequence,
            mtu=1500,
            flow_window=1024,
            handshake_type=1,
            socket_id=self.caller_socket_id,
            syn_cookie=0,
            peer_address=(0, 0, 0, 0),
            extensions=[],
        )
        reply_packet = self._send_and_receive(induction)
        reply = srt_parse_packet(reply_packet)
        if reply["kind"] != "control" or reply["control_type"] != 0:
            fail("SRT induction response is not a handshake")
        if reply["destination"] != self.caller_socket_id:
            fail("SRT induction response destination socket id mismatch")
        induction_handshake = srt_parse_handshake(reply["payload"])
        if (
            induction_handshake["version"] != 5
            or induction_handshake["handshake_type"] != 1
            or induction_handshake["extension_field"] != 0x4A17
            or induction_handshake["syn_cookie"] == 0
            or induction_handshake["socket_id"] == 0
        ):
            fail("SRT induction response is invalid")
        self.listener_socket_id = induction_handshake["socket_id"]

        extensions: list[tuple[int, bytes]] = [
            (5, srt_encode_stream_id(self.stream_id)),
        ]
        encrypted = self.cipher_code != 0
        capabilities_flags = 0x003F | (0x0100 if encrypted else 0)
        extensions.append(
            (
                1,
                srt_capabilities(
                    version=0x00010500,
                    flags=capabilities_flags,
                    receive_delay_ms=receiver_delay_ms,
                    send_delay_ms=sender_delay_ms,
                ),
            )
        )
        if encrypted:
            extensions.append(
                (
                    3,
                    srt_encode_km(
                        self.passphrase,
                        self.tx_key,
                        self.tx_salt,
                    ),
                )
            )
        conclusion = srt_handshake_packet(
            version=5,
            encryption=self.cipher_code,
            extension_field=1 | 4 | (2 if encrypted else 0),
            initial_sequence=self.initial_sequence,
            mtu=1500,
            flow_window=1024,
            handshake_type=0xFFFFFFFF,
            socket_id=self.caller_socket_id,
            syn_cookie=induction_handshake["syn_cookie"],
            peer_address=struct.unpack(
                ">4I",
                socket.inet_aton(self.server[0]) + (b"\x00" * 12),
            ),
            extensions=extensions,
            destination_socket_id=self.listener_socket_id,
        )
        response_packet = self._send_and_receive(conclusion)
        response = srt_parse_packet(response_packet)
        if response["kind"] != "control" or response["control_type"] != 0:
            fail("SRT conclusion response is not a handshake")
        if response["destination"] != self.caller_socket_id:
            fail("SRT conclusion response destination socket id mismatch")
        handshake = srt_parse_handshake(response["payload"])
        expected_extension_field = (1 | 2) if encrypted else 1
        if (
            handshake["version"] != 5
            or handshake["handshake_type"] != 0xFFFFFFFF
            or handshake["extension_field"] != expected_extension_field
            or handshake["encryption"] != self.cipher_code
            or handshake["socket_id"] != self.listener_socket_id
            or handshake["syn_cookie"] != 0
        ):
            fail(
                "SRT conclusion response fields are invalid: "
                f"{handshake['version']=} "
                f"{handshake['extension_field']=} "
                f"{handshake['encryption']=} "
                f"{handshake['socket_id']=}"
            )
        response_capabilities = srt_extension(handshake, 2)
        if response_capabilities is None or len(response_capabilities) != 12:
            fail("SRT conclusion response is missing HS response capabilities")
        response_version, response_flags = struct.unpack(
            ">II",
            response_capabilities[:8],
        )
        response_receiver_delay_ms, response_sender_delay_ms = struct.unpack(
            ">HH",
            response_capabilities[8:12],
        )
        if response_version < 0x00010000:
            fail(
                "SRT listener advertised invalid library version "
                f"0x{response_version:08x}"
            )
        if encrypted and (response_flags & 0x0100) == 0:
            fail("SRT listener did not advertise SECDIST")
        if encrypted:
            km_response = srt_extension(handshake, 4)
            if km_response is None:
                fail("SRT conclusion response is missing KM response")
            if len(km_response) == 4:
                state = struct.unpack(">I", km_response)[0]
                fail(f"SRT listener returned KM error state {state}")
            self.rx_key, self.rx_salt, key_length = srt_decode_km(
                self.passphrase,
                km_response,
            )
            if key_length != self.key_length:
                fail("SRT listener returned an unexpected key length")
        return {
            "listener_srt_version": response_version,
            "listener_srt_flags": response_flags,
            "listener_receive_delay_ms": response_receiver_delay_ms,
            "listener_sender_delay_ms": response_sender_delay_ms,
        }

    def send_data(
        self,
        payload: bytes,
        message_number: int = 1,
        timestamp: int = 0,
    ) -> int:
        sequence = self.next_sequence
        if self.cipher_code != 0:
            wire_payload = srt_encrypt_payload(
                self.tx_key,
                self.tx_salt,
                sequence,
                payload,
            )
            encryption = 1
        else:
            wire_payload = payload
            encryption = 0
        first_word = sequence & 0x7FFFFFFF
        second_word = (
            (3 << 30)
            | (1 << 29)
            | (encryption << 27)
            | (message_number & 0x03FFFFFF)
        )
        packet = (
            struct.pack(
                ">IIII",
                first_word,
                second_word,
                timestamp & 0xFFFFFFFF,
                self.listener_socket_id,
            )
            + wire_payload
        )
        self.sock.sendto(packet, self.server)
        self.next_sequence = (sequence + 1) % (1 << 31)
        return sequence

    def receive_data(self, timeout: float = 3.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            self.sock.settimeout(max(remaining, 0.01))
            packet, _ = self.sock.recvfrom(65535)
            parsed = srt_parse_packet(packet)
            if parsed["kind"] != "data":
                continue
            if parsed["destination"] != self.caller_socket_id:
                continue
            if self.cipher_code != 0:
                if parsed["encryption"] != 1:
                    fail("SRT subscriber received plaintext data unexpectedly")
                parsed["payload"] = srt_decrypt_payload(
                    self.rx_key,
                    self.rx_salt,
                    parsed["sequence"],
                    parsed["payload"],
                )
            elif parsed["encryption"] != 0:
                fail("SRT subscriber received encrypted data unexpectedly")
            return parsed
        fail("timed out waiting for SRT subscriber data")
        raise AssertionError


def srt_runtime_config(
    control_port: int,
    srt_port: int,
    token: str,
    cipher: str,
    passphrase: str,
) -> dict:
    return {
        "schema_version": 1,
        "server": {"id": f"rivulet-phase5-srt-{cipher}", "data_dir": "."},
        "control": {
            "enabled": True,
            "listen": f"127.0.0.1:{control_port}",
            "auth_token": token,
        },
        "audit": {"enabled": False},
        "srt": {
            "enabled": True,
            "listen": f"127.0.0.1:{srt_port}",
            "socket_id": 1397904385,
            "cookie_secret": "phase5-srt-interop-cookie-secret",
            "encryption_cipher": cipher,
            "encryption_passphrase": passphrase,
            "maximum_transmission_unit": 1500,
            "maximum_flow_window": 1024,
            "maximum_sessions": 8,
            "delivery_delay_us": 250000,
            "gap_abandonment_timeout_us": 200000,
            "peer_timeout_ms": 30000,
            "initial_sequence": 1,
            "streams": [
                {
                    "tenant": "acme",
                    "namespace": "live",
                    "stream_id": "news-1",
                }
            ],
        },
        "webrtc": {"enabled": False},
        "turn": {"enabled": False},
        "turn_server": {"enabled": False},
    }


def run_srt_check(binary: pathlib.Path, cipher: str) -> dict[str, float]:
    token = secrets.token_hex(16)
    control_port = free_port(socket.SOCK_STREAM)
    srt_port = free_port(socket.SOCK_DGRAM)
    passphrase = "" if cipher == "none" else "phase5-srt-interop-secret"
    config = srt_runtime_config(
        control_port,
        srt_port,
        token,
        cipher,
        passphrase,
    )
    with tempfile.TemporaryDirectory(prefix=f"rivulet-phase5-srt-{cipher}-") as temp:
        with RivuletProcess(
            binary,
            config,
            pathlib.Path(temp),
            control_port,
            token,
        ) as runtime:
            publisher = SrtClient(
                ("127.0.0.1", srt_port),
                "rivulet/acme/live/news-1?role=publisher",
                cipher,
                passphrase,
                initial_sequence=100,
                caller_socket_id=0x11111111,
            )
            subscriber = SrtClient(
                ("127.0.0.1", srt_port),
                "rivulet/acme/live/news-1?role=subscriber",
                cipher,
                passphrase,
                initial_sequence=100,
                caller_socket_id=0x22222222,
            )
            try:
                publisher_info = publisher.complete_handshake()
                if (
                    publisher_info["listener_receive_delay_ms"] != 250
                    or publisher_info["listener_sender_delay_ms"] != 250
                ):
                    fail(
                        "SRT listener did not negotiate configured 250 ms "
                        "TSBPD delay"
                    )
                subscriber_info = subscriber.complete_handshake(
                    receiver_delay_ms=300,
                    sender_delay_ms=120,
                )
                if (
                    subscriber_info["listener_receive_delay_ms"] != 250
                    or subscriber_info["listener_sender_delay_ms"] != 300
                ):
                    fail(
                        "SRT listener did not negotiate the maximum peer "
                        "TSBPD delay"
                    )
                payload = b"\x00\x00\x00\x01\x65phase5-srt-interop"
                publisher.send_data(payload, message_number=1, timestamp=0)
                received = subscriber.receive_data(timeout=5.0)
                if received["payload"] != payload:
                    fail("SRT subscriber payload did not match publisher payload")
                if received["sequence"] != 1:
                    fail(
                        "SRT subscriber expected server sequence 1, got "
                        f"{received['sequence']}"
                    )
                status, metrics = runtime.metrics()
                if status != 200:
                    fail("Control API metrics request failed")
                if metrics.get("rivulet_srt_datagrams_received_total", 0) < 2:
                    fail("SRT datagram receive metric was not incremented")
                return {
                    "listener_srt_version": publisher_info[
                        "listener_srt_version"
                    ],
                    "listener_receive_delay_ms": publisher_info[
                        "listener_receive_delay_ms"
                    ],
                    "listener_sender_delay_ms": publisher_info[
                        "listener_sender_delay_ms"
                    ],
                    "publisher_listener_socket_id": publisher.listener_socket_id,
                    "subscriber_listener_socket_id": subscriber.listener_socket_id,
                    "datagrams_received": metrics.get(
                        "rivulet_srt_datagrams_received_total",
                        0,
                    ),
                }
            finally:
                publisher.close()
                subscriber.close()


def run_libsrt_cli_check(
    binary: pathlib.Path,
    cipher: str = "aes_128",
) -> dict[str, float]:
    srt_live = shutil.which("srt-live-transmit")
    if srt_live is None:
        fail("srt-live-transmit is required for the official libsrt check")

    token = secrets.token_hex(16)
    control_port = free_port(socket.SOCK_STREAM)
    srt_port = free_port(socket.SOCK_DGRAM)
    passphrase = "" if cipher == "none" else "phase5-libsrt-cli-secret"
    config = srt_runtime_config(
        control_port,
        srt_port,
        token,
        cipher,
        passphrase,
    )
    with tempfile.TemporaryDirectory(prefix="rivulet-phase5-libsrt-") as temp:
        with RivuletProcess(
            binary,
            config,
            pathlib.Path(temp),
            control_port,
            token,
        ) as runtime:
            subscriber = SrtClient(
                ("127.0.0.1", srt_port),
                "rivulet/acme/live/news-1?role=subscriber",
                cipher,
                passphrase,
                initial_sequence=100,
                caller_socket_id=0x22223333,
            )
            subscriber_info = subscriber.complete_handshake()
            if (
                subscriber_info["listener_receive_delay_ms"] != 250
                or subscriber_info["listener_sender_delay_ms"] != 250
            ):
                subscriber.close()
                fail(
                    "SRT listener did not advertise 250 ms TSBPD "
                    "delay to official libsrt"
                )
            publisher_stream_id = "rivulet/acme/live/news-1?role=publisher"
            output_uri = (
                f"srt://127.0.0.1:{srt_port}?mode=caller"
                f"&streamid={publisher_stream_id}"
            )
            if cipher != "none":
                key_length = 16 if cipher == "aes_128" else 32
                output_uri += f"&passphrase={passphrase}&pbkeylen={key_length}"
            command = [
                srt_live,
                "-q",
                "-t:6",
                "file://con",
                output_uri,
            ]
            publisher_process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(0.8)
                if publisher_process.poll() is not None:
                    stderr = publisher_process.stderr.read().decode(
                        "utf-8",
                        errors="replace",
                    )
                    fail(
                        "official srt-live-transmit exited before sending: "
                        + stderr.strip()
                    )
                payload = b"\x00\x00\x00\x01\x65libsrt-cli-interop"
                assert publisher_process.stdin is not None
                publisher_process.stdin.write(payload)
                publisher_process.stdin.flush()
                try:
                    received = subscriber.receive_data(timeout=6.0)
                except Exception as exc:
                    stderr = b""
                    if publisher_process.stderr is not None:
                        if publisher_process.poll() is None:
                            publisher_process.terminate()
                            try:
                                publisher_process.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                publisher_process.kill()
                                publisher_process.wait(timeout=2)
                        stderr = publisher_process.stderr.read()
                    fail(
                        "official libsrt media receive failed: "
                        f"{exc}; stderr="
                        f"{stderr.decode('utf-8', errors='replace').strip()}"
                    )
                received_payload = received["payload"]
                if not received_payload.startswith(payload):
                    fail(
                        "official libsrt publisher payload mismatch: "
                        f"{received_payload[:64]!r}"
                    )
                if any(byte != 0 for byte in received_payload[len(payload) :]):
                    fail("official libsrt publisher payload had non-zero padding")
                status, metrics = runtime.metrics()
                if status != 200:
                    fail("Control API metrics request failed")
                return {
                    "cipher": cipher,
                    "listener_srt_version": subscriber_info[
                        "listener_srt_version"
                    ],
                    "listener_receive_delay_ms": subscriber_info[
                        "listener_receive_delay_ms"
                    ],
                    "listener_sender_delay_ms": subscriber_info[
                        "listener_sender_delay_ms"
                    ],
                    "datagrams_received": metrics.get(
                        "rivulet_srt_datagrams_received_total",
                        0,
                    ),
                    "datagrams_sent": metrics.get(
                        "rivulet_srt_datagrams_sent_total",
                        0,
                    ),
                }
            finally:
                subscriber.close()
                if publisher_process.stdin is not None:
                    publisher_process.stdin.close()
                if publisher_process.poll() is None:
                    publisher_process.terminate()
                try:
                    publisher_process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    publisher_process.kill()
                    publisher_process.wait(timeout=3)


def run_ffmpeg_srt_check(
    binary: pathlib.Path,
    ffmpeg_path: pathlib.Path,
    cipher: str,
) -> dict[str, float]:
    """Run real ffmpeg/libSRT push/play over loopback with SRT encryption."""
    ffmpeg = str(ffmpeg_path)
    if cipher not in ("aes_128", "aes_256"):
        fail(f"unsupported ffmpeg SRT test cipher: {cipher}")
    token = secrets.token_hex(16)
    control_port = free_port(socket.SOCK_STREAM)
    srt_port = free_port(socket.SOCK_DGRAM)
    passphrase = "phase5-ffmpeg-srt-secret"
    key_length = 16 if cipher == "aes_128" else 32
    config = srt_runtime_config(
        control_port,
        srt_port,
        token,
        cipher,
        passphrase,
    )
    # FFmpeg's raw H264 output is exercised as an opaque SRT application
    # payload so libx264 access-unit boundaries cannot be mistaken for SRT
    # keyframe metadata. Annex-B keyframe behavior is covered separately by
    # the local SRT and libsrt checks above.
    config["srt"]["track_kind"] = "data"
    config["srt"]["codec"] = "unknown"
    config["srt"]["payload_format"] = "samples"

    def srt_uri(role: str) -> str:
        return (
            f"srt://127.0.0.1:{srt_port}?mode=caller"
            f"&streamid=rivulet/acme/live/news-1?role={role}"
            f"&pbkeylen={key_length}&passphrase={passphrase}"
        )

    with tempfile.TemporaryDirectory(
        prefix=f"rivulet-phase5-ffmpeg-srt-{cipher}-",
    ) as temp:
        temp_path = pathlib.Path(temp)
        player_progress = temp_path / "player.progress"
        player_err_path = temp_path / "player.err"
        publisher_err_path = temp_path / "publisher.err"
        with RivuletProcess(
            binary,
            config,
            temp_path,
            control_port,
            token,
        ) as runtime:
            player_command = [
                ffmpeg,
                "-hide_banner",
                "-nostdin",
                "-loglevel",
                "warning",
                "-progress",
                str(player_progress),
                "-f",
                "h264",
                "-framerate",
                "10",
                "-i",
                srt_uri("subscriber"),
                "-frames:v",
                "4",
                "-f",
                "null",
                "/dev/null",
            ]
            publisher_command = [
                ffmpeg,
                "-hide_banner",
                "-nostdin",
                "-loglevel",
                "warning",
                "-re",
                "-f",
                "lavfi",
                "-i",
                "color=c=black:s=64x64:r=10:d=2",
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-g",
                "10",
                "-keyint_min",
                "10",
                "-sc_threshold",
                "0",
                "-bf",
                "0",
                "-pix_fmt",
                "yuv420p",
                "-f",
                "h264",
                srt_uri("publisher"),
            ]
            player = None
            publisher = None
            player_err_file = player_err_path.open("wb")
            publisher_err_file = publisher_err_path.open("wb")
            player_rc = None
            publisher_rc = None
            failure = None
            try:
                player = subprocess.Popen(
                    player_command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=player_err_file,
                )
                deadline = time.monotonic() + 6.0
                connected = False
                while time.monotonic() < deadline:
                    if player.poll() is not None:
                        failure = (
                            "ffmpeg SRT subscriber exited before publisher "
                            f"started with code {player.returncode}"
                        )
                        break
                    status, metrics = runtime.metrics()
                    if (
                        status == 200
                        and metrics.get("rivulet_srt_sessions", 0) >= 1
                    ):
                        connected = True
                        break
                    time.sleep(0.05)
                if failure is None and not connected:
                    failure = (
                        "timed out waiting for ffmpeg SRT subscriber "
                        "handshake"
                    )
                if failure is None:
                    publisher = subprocess.Popen(
                        publisher_command,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=publisher_err_file,
                    )
                    try:
                        player_rc = player.wait(timeout=12.0)
                    except subprocess.TimeoutExpired:
                        failure = "ffmpeg SRT player timed out"
                    try:
                        publisher_rc = publisher.wait(timeout=12.0)
                    except subprocess.TimeoutExpired:
                        if failure is None:
                            failure = "ffmpeg SRT publisher timed out"
            finally:
                for process in (publisher, player):
                    if process is not None and process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=2.0)
                player_err_file.close()
                publisher_err_file.close()

            player_err = player_err_path.read_text(
                encoding="utf-8",
                errors="replace",
            )
            publisher_err = publisher_err_path.read_text(
                encoding="utf-8",
                errors="replace",
            )
            if failure is None and player_rc != 0:
                failure = (
                    f"ffmpeg SRT player exited with code {player_rc}: "
                    f"{player_err.strip()}"
                )
            if failure is None and publisher_rc != 0:
                failure = (
                    f"ffmpeg SRT publisher exited with code {publisher_rc}: "
                    f"{publisher_err.strip()}"
                )
            if failure is not None:
                fail(
                    f"{failure}; player_err={player_err.strip()}; "
                    f"publisher_err={publisher_err.strip()}"
                )

            progress_text = player_progress.read_text(
                encoding="utf-8",
                errors="replace",
            )
            played_frames = 0
            for line in progress_text.splitlines():
                if not line.startswith("frame="):
                    continue
                try:
                    played_frames = int(line.split("=", 1)[1])
                except ValueError:
                    continue
            if played_frames < 4:
                fail(
                    "ffmpeg SRT player did not receive four H264 frames: "
                    f"progress={progress_text!r} err={player_err!r}"
                )

            status, metrics = runtime.metrics()
            if status != 200:
                fail("Control API metrics request failed")
            if metrics.get("rivulet_srt_datagrams_received_total", 0) <= 0:
                fail("ffmpeg SRT receive metric was not incremented")
            if metrics.get("rivulet_srt_datagrams_sent_total", 0) <= 0:
                fail("ffmpeg SRT send metric was not incremented")
            if metrics.get("rivulet_srt_subscriber_frames_enqueued_total", 0) <= 0:
                fail("ffmpeg SRT subscriber enqueued no frames")
            if metrics.get("rivulet_srt_subscriber_frames_sent_total", 0) <= 0:
                fail("ffmpeg SRT subscriber sent no frames")
            if metrics.get("rivulet_srt_peer_errors_received_total", 0) != 0:
                fail("ffmpeg SRT peer reported a SRT peer error")
            return {
                "cipher": cipher,
                "played_frames": float(played_frames),
                "subscriber_frames_enqueued": metrics.get(
                    "rivulet_srt_subscriber_frames_enqueued_total",
                    0,
                ),
                "subscriber_frames_sent": metrics.get(
                    "rivulet_srt_subscriber_frames_sent_total",
                    0,
                ),
                "subscriber_packets_sent": metrics.get(
                    "rivulet_srt_subscriber_packets_sent_total",
                    0,
                ),
                "datagrams_received": metrics.get(
                    "rivulet_srt_datagrams_received_total",
                    0,
                ),
                "datagrams_sent": metrics.get(
                    "rivulet_srt_datagrams_sent_total",
                    0,
                ),
            }


class RivuletProcess:
    def __init__(
        self,
        binary: pathlib.Path,
        config: dict,
        temp_dir: pathlib.Path,
        control_port: int,
        token: str,
    ) -> None:
        self.binary = binary
        self.config = config
        self.temp_dir = temp_dir
        self.control_port = control_port
        self.token = token
        self.log_path = temp_dir / "rivulet.log"
        self.process: subprocess.Popen[bytes] | None = None
        self.log_handle = None

    def __enter__(self) -> "RivuletProcess":
        config_path = self.temp_dir / "config.json"
        config_path.write_text(
            json.dumps(self.config, indent=2),
            encoding="utf-8",
        )
        self.log_handle = self.log_path.open("wb")
        self.process = subprocess.Popen(
            [str(self.binary), "--config", str(config_path), "--serve"],
            cwd=self.temp_dir,
            stdin=subprocess.DEVNULL,
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self._dump_log_and_fail(
                    f"Rivulet exited with code {self.process.returncode}"
                )
            try:
                status, _ = self.metrics()
                if status == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.05)
        self._dump_log_and_fail("timed out waiting for Control API readiness")
        raise AssertionError

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        if self.log_handle is not None:
            self.log_handle.close()

    def _dump_log_and_fail(self, message: str) -> None:
        self.__exit__(None, None, None)
        log = self.log_path.read_text(encoding="utf-8", errors="replace")
        fail(f"{message}\n--- Rivulet log ---\n{log[-4000:]}")

    def metrics(self) -> tuple[int, dict[str, float]]:
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.control_port,
            timeout=1.0,
        )
        try:
            connection.request(
                "GET",
                "/v0/metrics",
                headers={"Authorization": f"Bearer {self.token}"},
            )
            response = connection.getresponse()
            body = response.read().decode("utf-8")
            status = response.status
        finally:
            connection.close()
        if status != 200:
            return status, {}
        values: dict[str, float] = {}
        for line in body.splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                try:
                    values[parts[0]] = float(parts[1])
                except ValueError:
                    pass
        return status, values


def run_turn_tcp_check(binary: pathlib.Path) -> dict[str, float]:
    token = secrets.token_hex(16)
    control_port = free_port(socket.SOCK_STREAM)
    turn_udp_port = free_port(socket.SOCK_DGRAM)
    turn_tcp_port = free_port(socket.SOCK_STREAM)
    relay_start = free_udp_range(4)
    username = "phase5-user"
    password = "phase5-secret"
    realm = "rivulet-interop"
    config = {
        "schema_version": 1,
        "server": {"id": "rivulet-phase5-turn-interop", "data_dir": "."},
        "control": {
            "enabled": True,
            "listen": f"127.0.0.1:{control_port}",
            "auth_token": token,
        },
        "audit": {"enabled": False},
        "srt": {"enabled": False},
        "webrtc": {"enabled": False},
        "turn": {"enabled": False},
        "turn_server": {
            "enabled": True,
            "listen": f"127.0.0.1:{turn_udp_port}",
            "tcp_listen": f"127.0.0.1:{turn_tcp_port}",
            "realm": realm,
            "nonce": "",
            "software": "Rivulet Phase5 Interop",
            "credentials": [{"username": username, "password": password}],
            "ipv4_relay_address": "127.0.0.1",
            "ipv6_relay_address": "",
            "relay_port_start": relay_start,
            "relay_port_end": relay_start + 3,
            "maximum_allocations": 4,
            "maximum_allocations_per_user": 4,
            "maximum_permissions_per_allocation": 8,
            "maximum_channels_per_allocation": 8,
            "reservation_lifetime_seconds": 30,
            "maximum_reservations": 4,
            "supports_dont_fragment": False,
            "raw_icmp": False,
            "maximum_datagram_size": 65535,
            "maximum_tcp_connections": 4,
            "maximum_tcp_message_size": 16384,
        },
    }
    with tempfile.TemporaryDirectory(prefix="rivulet-phase5-turn-") as temp:
        with RivuletProcess(
            binary,
            config,
            pathlib.Path(temp),
            control_port,
            token,
        ) as runtime:
            peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            peer.bind(("127.0.0.1", 0))
            peer.settimeout(3.0)
            peer_address = peer.getsockname()
            client = socket.create_connection(
                ("127.0.0.1", turn_tcp_port),
                timeout=3.0,
            )
            client.settimeout(3.0)
            try:
                challenge_txid = secrets.token_bytes(12)
                allocate_attrs = [
                    stun_attr(
                        ATTR_REQUESTED_TRANSPORT,
                        b"\x11\x00\x00\x00",
                    )
                ]
                client.sendall(
                    stun_build(
                        stun_type(CLASS_REQUEST, METHOD_ALLOCATE),
                        challenge_txid,
                        allocate_attrs,
                    )
                )
                challenge = recv_turn_frame(client)
                challenge_attrs = parse_stun_attributes(challenge)
                verify_stun_security(
                    challenge,
                    None,
                    require_integrity=False,
                )
                challenge_code = stun_error_code(challenge_attrs)
                if challenge_code != 401:
                    fail(f"expected TURN 401 challenge, got {challenge_code}")
                realm_bytes = stun_attr_value(challenge_attrs, ATTR_REALM)
                nonce_bytes = stun_attr_value(challenge_attrs, ATTR_NONCE)
                auth_realm = realm_bytes.decode("utf-8")
                auth_nonce = nonce_bytes
                key = long_term_key(username, auth_realm, password)

                allocate_txid = secrets.token_bytes(12)
                authenticated_allocate_attrs = [
                    stun_attr(
                        ATTR_REQUESTED_TRANSPORT,
                        b"\x11\x00\x00\x00",
                    ),
                    stun_attr(ATTR_USERNAME, username.encode("utf-8")),
                    stun_attr(ATTR_REALM, auth_realm.encode("utf-8")),
                    stun_attr(ATTR_NONCE, auth_nonce),
                ]
                client.sendall(
                    stun_build(
                        stun_type(CLASS_REQUEST, METHOD_ALLOCATE),
                        allocate_txid,
                        authenticated_allocate_attrs,
                        key=key,
                    )
                )
                allocate_response = recv_turn_frame(client)
                allocate_response_attrs = parse_stun_attributes(allocate_response)
                verify_stun_security(
                    allocate_response,
                    key,
                    require_integrity=True,
                )
                allocate_code = stun_error_code(allocate_response_attrs)
                if allocate_code is not None:
                    fail(f"TURN Allocate failed with {allocate_code}")
                relayed = stun_parse_xor_address(
                    stun_attr_value(
                        allocate_response_attrs,
                        ATTR_XOR_RELAYED_ADDRESS,
                    ),
                    allocate_txid,
                )
                _ = stun_parse_xor_address(
                    stun_attr_value(
                        allocate_response_attrs,
                        ATTR_XOR_MAPPED_ADDRESS,
                    ),
                    allocate_txid,
                )

                permission_txid = secrets.token_bytes(12)
                permission_attrs = [
                    stun_xor_address(
                        ATTR_XOR_PEER_ADDRESS,
                        peer_address,
                        permission_txid,
                    ),
                    stun_attr(ATTR_USERNAME, username.encode("utf-8")),
                    stun_attr(ATTR_REALM, auth_realm.encode("utf-8")),
                    stun_attr(ATTR_NONCE, auth_nonce),
                ]
                client.sendall(
                    stun_build(
                        stun_type(CLASS_REQUEST, METHOD_CREATE_PERMISSION),
                        permission_txid,
                        permission_attrs,
                        key=key,
                    )
                )
                permission_response = recv_turn_frame(client)
                permission_response_attrs = parse_stun_attributes(
                    permission_response
                )
                verify_stun_security(
                    permission_response,
                    key,
                    require_integrity=True,
                )
                permission_code = stun_error_code(permission_response_attrs)
                if permission_code is not None:
                    fail(f"TURN CreatePermission failed with {permission_code}")

                send_txid = secrets.token_bytes(12)
                send_attrs = [
                    stun_xor_address(
                        ATTR_XOR_PEER_ADDRESS,
                        peer_address,
                        send_txid,
                    ),
                    stun_attr(ATTR_DATA, b"turn-tcp-send"),
                    stun_attr(ATTR_USERNAME, username.encode("utf-8")),
                    stun_attr(ATTR_REALM, auth_realm.encode("utf-8")),
                    stun_attr(ATTR_NONCE, auth_nonce),
                ]
                client.sendall(
                    stun_build(
                        stun_type(CLASS_INDICATION, METHOD_SEND),
                        send_txid,
                        send_attrs,
                        key=key,
                    )
                )
                peer_data, peer_source = peer.recvfrom(2048)
                if peer_data != b"turn-tcp-send":
                    fail("TURN Send indication did not reach the UDP peer")
                if peer_source[1] != relayed[1]:
                    fail("TURN relayed source port did not match the allocation")
                peer.sendto(peer_data, peer_source)
                data_indication = recv_turn_frame(client)
                data_attrs = parse_stun_attributes(data_indication)
                verify_stun_security(
                    data_indication,
                    key,
                    require_integrity=True,
                )
                data_type = struct.unpack(">H", data_indication[:2])[0]
                if data_type != stun_type(CLASS_INDICATION, METHOD_DATA):
                    fail("expected TURN Data indication")
                if stun_attr_value(data_attrs, ATTR_DATA) != b"turn-tcp-send":
                    fail("TURN Data indication payload mismatch")
                if stun_parse_xor_address(
                    stun_attr_value(data_attrs, ATTR_XOR_PEER_ADDRESS),
                    data_indication[8:20],
                ) != peer_address:
                    fail("TURN Data indication peer mismatch")

                channel = 0x4000
                bind_txid = secrets.token_bytes(12)
                bind_attrs = [
                    stun_attr(
                        ATTR_CHANNEL_NUMBER,
                        struct.pack(">HH", channel, 0),
                    ),
                    stun_xor_address(
                        ATTR_XOR_PEER_ADDRESS,
                        peer_address,
                        bind_txid,
                    ),
                    stun_attr(ATTR_USERNAME, username.encode("utf-8")),
                    stun_attr(ATTR_REALM, auth_realm.encode("utf-8")),
                    stun_attr(ATTR_NONCE, auth_nonce),
                ]
                client.sendall(
                    stun_build(
                        stun_type(CLASS_REQUEST, METHOD_CHANNEL_BIND),
                        bind_txid,
                        bind_attrs,
                        key=key,
                    )
                )
                bind_response = recv_turn_frame(client)
                bind_response_attrs = parse_stun_attributes(bind_response)
                verify_stun_security(
                    bind_response,
                    key,
                    require_integrity=True,
                )
                bind_code = stun_error_code(bind_response_attrs)
                if bind_code is not None:
                    fail(f"TURN ChannelBind failed with {bind_code}")

                channel_payload = b"turn-tcp-channel"
                padded = (len(channel_payload) + 3) & ~3
                channel_frame = (
                    struct.pack(">HH", channel, len(channel_payload))
                    + channel_payload
                    + (b"\x00" * (padded - len(channel_payload)))
                )
                client.sendall(channel_frame)
                peer_data, peer_source = peer.recvfrom(2048)
                if peer_data != channel_payload:
                    fail("TURN ChannelData did not reach the UDP peer")
                peer.sendto(peer_data, peer_source)
                channel_response = recv_turn_frame(client)
                response_channel, response_payload = parse_channel_data(
                    channel_response
                )
                if response_channel != channel or response_payload != channel_payload:
                    fail("TURN ChannelData response mismatch")
                if len(channel_response) % 4 != 0:
                    fail("TURN TCP ChannelData response was not 4-byte aligned")

                status, metrics = runtime.metrics()
                if status != 200:
                    fail("Control API metrics request failed")
                expected_metrics = {
                    "rivulet_turn_server_tcp_connections_active": 1,
                }
                for name, expected in expected_metrics.items():
                    if metrics.get(name) != expected:
                        fail(
                            f"metric {name}: expected {expected}, got {metrics.get(name)}"
                        )
                for name in (
                    "rivulet_turn_server_tcp_connections_accepted_total",
                    "rivulet_turn_server_tcp_messages_received_total",
                    "rivulet_turn_server_tcp_messages_sent_total",
                ):
                    if metrics.get(name, 0) < 1:
                        fail(f"metric {name} was not incremented")
                return metrics
            finally:
                client.close()
                peer.close()


def check_external_tool_availability(
    ffmpeg_override: str | None = None,
) -> str | None:
    ffmpeg = ffmpeg_override or shutil.which("ffmpeg")
    ffmpeg_with_srt: str | None = None
    if ffmpeg is None:
        print("SKIP ffmpeg SRT: ffmpeg is not installed")
    else:
        proc = subprocess.run(
            [ffmpeg, "-hide_banner", "-protocols"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            text=True,
        )
        lines = {line.strip() for line in proc.stdout.splitlines()}
        if "srt" in lines:
            ffmpeg_with_srt = ffmpeg
            print(
                "INFO ffmpeg SRT: available for local push/play "
                f"verification ({ffmpeg})"
            )
        else:
            print(
                f"SKIP ffmpeg SRT: {ffmpeg} lacks the srt protocol "
                "(a libsrt-enabled ffmpeg is required)"
            )
    if shutil.which("tshark") is None:
        print("SKIP tshark: tshark is not installed")
    else:
        print("INFO tshark: available for offline pcap decoding")
    if shutil.which("tcpdump") is None:
        print("SKIP tcpdump: tcpdump is not installed")
    else:
        print(
            "INFO tcpdump: present, but loopback BPF capture requires elevated "
            "permissions and is not attempted by this script"
        )
    return ffmpeg_with_srt


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--binary",
        default=str(ROOT / "zig-out" / "bin" / "rivulet"),
        help="path to a locally built Rivulet binary",
    )
    parser.add_argument(
        "--turn-only",
        action="store_true",
        help="run only the independent TURN-over-TCP check",
    )
    parser.add_argument(
        "--srt-only",
        action="store_true",
        help="run only the independent SRT checks",
    )
    parser.add_argument(
        "--libsrt-only",
        action="store_true",
        help="run only the official srt-live-transmit interoperability check",
    )
    parser.add_argument(
        "--ffmpeg",
        default=None,
        help="path to a libsrt-enabled ffmpeg binary",
    )
    parser.add_argument(
        "--ffmpeg-only",
        action="store_true",
        help="run only the ffmpeg/libsrt encrypted SRT push/play check",
    )
    args = parser.parse_args()
    binary = pathlib.Path(args.binary)
    if not binary.is_file():
        fail(f"Rivulet binary not found: {binary}")
    ffmpeg = check_external_tool_availability(args.ffmpeg)
    if args.ffmpeg_only:
        if ffmpeg is None:
            fail("a libsrt-enabled ffmpeg is required for --ffmpeg-only")
        for cipher in ("aes_128", "aes_256"):
            result = run_ffmpeg_srt_check(binary, pathlib.Path(ffmpeg), cipher)
            print(
                f"PASS ffmpeg/libsrt SRT {cipher}: encrypted push/play "
                f"played_frames={result['played_frames']:.0f}"
            )
            print(
                f"INFO ffmpeg {cipher}: subscriber_frames_sent="
                f"{result['subscriber_frames_sent']:.0f} "
                f"subscriber_packets_sent="
                f"{result['subscriber_packets_sent']:.0f} "
                f"datagrams_received={result['datagrams_received']:.0f} "
                f"datagrams_sent={result['datagrams_sent']:.0f}"
            )
        return 0
    if args.libsrt_only:
        for cipher in ("none", "aes_128", "aes_256"):
            result = run_libsrt_cli_check(binary, cipher)
            print(
                f"PASS official libsrt {cipher}: srt-live-transmit handshake "
                "and media exchange with 250 ms negotiated TSBPD delay"
            )
            print(
                "INFO official libsrt {cipher} metrics: received={received:.0f} "
                "sent={sent:.0f}".format(
                    cipher=cipher,
                    received=result.get("datagrams_received", 0),
                    sent=result.get("datagrams_sent", 0),
                )
            )
        return 0
    if not args.srt_only:
        turn_metrics = run_turn_tcp_check(binary)
        print(
            "PASS TURN-over-TCP: 401 challenge, Allocate, CreatePermission, "
            "Send/Data, ChannelBind and ChannelData"
        )
        print(
            "INFO TURN metrics: accepted={:.0f} received={:.0f} sent={:.0f}".format(
                turn_metrics.get(
                    "rivulet_turn_server_tcp_connections_accepted_total",
                    0,
                ),
                turn_metrics.get(
                    "rivulet_turn_server_tcp_messages_received_total",
                    0,
                ),
                turn_metrics.get(
                    "rivulet_turn_server_tcp_messages_sent_total",
                    0,
                ),
            )
        )
    if args.turn_only:
        return 0
    for cipher in ("none", "aes_128", "aes_256"):
        result = run_srt_check(binary, cipher)
        print(
            f"PASS SRT {cipher}: handshake, key exchange, encrypted media "
            "publisher-to-subscriber loopback"
            if cipher != "none"
            else "PASS SRT none: handshake and media publisher-to-subscriber loopback"
        )
        print(
            "INFO SRT {cipher}: listener_srt_version=0x{version:08x} "
            "tsbpd_ms={receive_delay:.0f}/{send_delay:.0f} "
            "datagrams_received={count:.0f}".format(
                cipher=cipher,
                version=result["listener_srt_version"],
                receive_delay=result["listener_receive_delay_ms"],
                send_delay=result["listener_sender_delay_ms"],
                count=result["datagrams_received"],
            )
        )
    if shutil.which("srt-live-transmit") is None:
        print("SKIP official libsrt: srt-live-transmit is not installed")
    else:
        for cipher in ("none", "aes_128", "aes_256"):
            result = run_libsrt_cli_check(binary, cipher)
            print(
                f"PASS official libsrt {cipher}: srt-live-transmit handshake "
                "and media exchange with 250 ms negotiated TSBPD delay"
            )
            print(
                "INFO official libsrt {cipher} metrics: received={received:.0f} "
                "sent={sent:.0f}".format(
                    cipher=cipher,
                    received=result.get("datagrams_received", 0),
                    sent=result.get("datagrams_sent", 0),
                )
            )
    if ffmpeg is None:
        print(
            "SKIP ffmpeg SRT push/play: no libsrt-enabled ffmpeg available"
        )
    else:
        for cipher in ("aes_128", "aes_256"):
            result = run_ffmpeg_srt_check(
                binary,
                pathlib.Path(ffmpeg),
                cipher,
            )
            print(
                f"PASS ffmpeg/libsrt SRT {cipher}: encrypted push/play "
                f"played_frames={result['played_frames']:.0f}"
            )
            print(
                f"INFO ffmpeg {cipher}: subscriber_frames_sent="
                f"{result['subscriber_frames_sent']:.0f} "
                f"subscriber_packets_sent="
                f"{result['subscriber_packets_sent']:.0f} "
                f"datagrams_received={result['datagrams_received']:.0f} "
                f"datagrams_sent={result['datagrams_sent']:.0f}"
            )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL {exc}", file=sys.stderr)
        sys.exit(1)
