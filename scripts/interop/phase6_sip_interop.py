#!/usr/bin/env python3
"""Loopback SIP/2.0 interoperability oracle for Rivulet Phase 6.

This development-only harness uses only the Python standard library. It runs
the native Rivulet CLI against a temporary loopback configuration and verifies
RFC 7616 Digest authentication, REGISTER bindings, MESSAGE, and an
INVITE/401-ACK/INVITE/100/200/ACK/BYE flow over UDP and TCP.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import secrets
import socket
import subprocess
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BINARY = ROOT / "zig-out" / "bin" / "rivulet"
DOMAIN = "example.com"
REALM = "example"
USERNAME = "alice"
PASSWORD = "secret"


def fail(message: str) -> None:
    raise RuntimeError(message)


def reserve_dual_port() -> int:
    for _ in range(64):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            return int(port)
        finally:
            tcp.close()
            udp.close()
    fail("could not reserve a loopback port for both UDP and TCP")
    raise AssertionError


def build_request(
    *,
    method: str,
    request_uri: str,
    branch: str,
    cseq: int,
    call_id: str,
    from_value: str,
    to_value: str,
    transport: str = "UDP",
    extra_headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
    content_type: str | None = None,
) -> bytes:
    lines = [
        f"{method} {request_uri} SIP/2.0",
        f"Via: SIP/2.0/{transport} 127.0.0.1:5060;branch={branch}",
        "Max-Forwards: 70",
        f"To: {to_value}",
        f"From: {from_value}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} {method}",
    ]
    for name, value in extra_headers or []:
        lines.append(f"{name}: {value}")
    if content_type is not None:
        lines.append(f"Content-Type: {content_type}")
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body


def parse_message(data: bytes) -> dict[str, object]:
    head, separator, body = data.partition(b"\r\n\r\n")
    if not separator:
        fail("SIP message has no header terminator")
    lines = head.decode("utf-8").split("\r\n")
    start_line = lines[0]
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            fail(f"malformed SIP header: {line!r}")
        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
    parts = start_line.split(" ", 2)
    if len(parts) < 2:
        fail(f"malformed SIP start line: {start_line!r}")
    status = int(parts[1]) if parts[0] == "SIP/2.0" else None
    return {
        "start_line": start_line,
        "status": status,
        "method": None if status is not None else parts[0],
        "headers": headers,
        "body": body,
    }


def headers_named(
    message: dict[str, object],
    wanted: str,
) -> list[str]:
    headers = message["headers"]
    assert isinstance(headers, list)
    return [
        value
        for name, value in headers
        if name.lower() == wanted.lower()
    ]


def header_one(message: dict[str, object], wanted: str) -> str:
    values = headers_named(message, wanted)
    if len(values) != 1:
        fail(f"expected one {wanted} header, found {len(values)}")
    return values[0]


def parse_digest_challenge(value: str) -> dict[str, str]:
    if not value.lower().startswith("digest "):
        fail(f"unexpected authentication scheme: {value!r}")
    text = value[7:]
    params: dict[str, str] = {}
    index = 0
    while index < len(text):
        while index < len(text) and text[index] in " ,\t":
            index += 1
        if index >= len(text):
            break
        equals = text.find("=", index)
        if equals < 0:
            fail(f"malformed Digest parameter: {text[index:]!r}")
        key = text[index:equals].strip().lower()
        index = equals + 1
        while index < len(text) and text[index] in " \t":
            index += 1
        if index < len(text) and text[index] == '"':
            index += 1
            chars: list[str] = []
            while index < len(text):
                char = text[index]
                if char == "\\" and index + 1 < len(text):
                    chars.append(text[index + 1])
                    index += 2
                    continue
                if char == '"':
                    index += 1
                    break
                chars.append(char)
                index += 1
            params[key] = "".join(chars)
        else:
            end = text.find(",", index)
            if end < 0:
                end = len(text)
            params[key] = text[index:end].strip()
            index = end
        while index < len(text) and text[index] in " \t":
            index += 1
        if index < len(text) and text[index] == ",":
            index += 1
    return params


def choose_sha256_challenge(response: dict[str, object]) -> dict[str, str]:
    for value in headers_named(response, "WWW-Authenticate"):
        challenge = parse_digest_challenge(value)
        if challenge.get("algorithm", "MD5").upper() == "SHA-256":
            if challenge.get("qop") != "auth":
                fail("server did not offer Digest qop=auth")
            return challenge
    fail("server did not offer a SHA-256 Digest challenge")
    raise AssertionError


def digest_authorization(
    response: dict[str, object],
    *,
    method: str,
    request_uri: str,
    cnonce: str,
    nc: int,
) -> str:
    challenge = choose_sha256_challenge(response)
    realm = challenge["realm"]
    nonce = challenge["nonce"]
    opaque = challenge.get("opaque")
    nc_text = f"{nc:08x}"
    ha1 = hashlib.sha256(
        f"{USERNAME}:{realm}:{PASSWORD}".encode()
    ).hexdigest()
    ha2 = hashlib.sha256(
        f"{method}:{request_uri}".encode()
    ).hexdigest()
    digest_response = hashlib.sha256(
        f"{ha1}:{nonce}:{nc_text}:{cnonce}:auth:{ha2}".encode()
    ).hexdigest()
    fields = [
        f'username="{USERNAME}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{request_uri}"',
        "algorithm=SHA-256",
        "qop=auth",
        f"nc={nc_text}",
        f'cnonce="{cnonce}"',
        f'response="{digest_response}"',
    ]
    if opaque is not None:
        fields.append(f'opaque="{opaque}"')
    return "Digest " + ", ".join(fields)


def expect_status(message: dict[str, object], status: int) -> None:
    actual = message["status"]
    if actual != status:
        fail(f"expected SIP {status}, got {actual}: {message['start_line']}")


class UdpClient:
    def __init__(self) -> None:
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(2.0)

    def close(self) -> None:
        self.socket.close()

    def send(self, port: int, wire: bytes) -> None:
        self.socket.sendto(wire, ("127.0.0.1", port))

    def receive(self) -> dict[str, object]:
        data, _ = self.socket.recvfrom(65_535)
        return parse_message(data)

    def expect_no_datagram(self, timeout: float = 0.15) -> None:
        old_timeout = self.socket.gettimeout()
        self.socket.settimeout(timeout)
        try:
            try:
                self.socket.recvfrom(65_535)
            except socket.timeout:
                return
            fail("expected no SIP response")
        finally:
            self.socket.settimeout(old_timeout)


class TcpClient:
    def __init__(self, port: int) -> None:
        self.socket = socket.create_connection(
            ("127.0.0.1", port),
            timeout=2.0,
        )
        self.socket.settimeout(2.0)
        self.buffer = bytearray()

    def close(self) -> None:
        self.socket.close()

    def send(self, wire: bytes) -> None:
        self.socket.sendall(wire)

    def send_fragmented(self, wire: bytes) -> None:
        split = max(1, len(wire) // 3)
        self.socket.sendall(wire[:split])
        time.sleep(0.02)
        self.socket.sendall(wire[split:])

    def receive(self) -> dict[str, object]:
        while True:
            header_end = self.buffer.find(b"\r\n\r\n")
            if header_end >= 0:
                header_block = bytes(self.buffer[:header_end])
                content_length = 0
                for line in header_block.decode("utf-8").split("\r\n")[1:]:
                    name, value = line.split(":", 1)
                    if name.strip().lower() == "content-length":
                        content_length = int(value.strip())
                total = header_end + 4 + content_length
                if len(self.buffer) >= total:
                    data = bytes(self.buffer[:total])
                    del self.buffer[:total]
                    return parse_message(data)
            chunk = self.socket.recv(4096)
            if not chunk:
                fail("SIP TCP connection closed before a complete response")
            self.buffer.extend(chunk)


def start_server(
    binary: pathlib.Path,
    port: int,
    config_path: pathlib.Path,
) -> subprocess.Popen[str]:
    config = {
        "schema_version": 1,
        "server": {"id": "rivulet-sip-interop"},
        "control": {"enabled": False},
        "sip": {
            "enabled": True,
            "udp_listen": f"127.0.0.1:{port}",
            "tcp_listen": f"127.0.0.1:{port}",
            "domain": DOMAIN,
            "realm": REALM,
            "contact_uri": f"sip:rivulet@127.0.0.1:{port}",
            "credentials": [
                {"username": USERNAME, "password": PASSWORD}
            ],
            "minimum_expires_seconds": 60,
            "default_expires_seconds": 600,
            "maximum_expires_seconds": 3600,
            "maximum_message_size": 16_384,
            "maximum_tcp_connections": 4,
        },
    }
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return subprocess.Popen(
        [str(binary), "--config", str(config_path), "--serve"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def wait_until_ready(
    process: subprocess.Popen[str],
    port: int,
) -> None:
    client = UdpClient()
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = process.stdout.read() if process.stdout else ""
                fail(f"Rivulet exited before readiness:\n{output}")
            try:
                wire = build_request(
                    method="OPTIONS",
                    request_uri=f"sip:{DOMAIN}",
                    branch=f"z9hG4bKready-{secrets.token_hex(4)}",
                    cseq=1,
                    call_id=f"ready-{secrets.token_hex(4)}",
                    from_value=(
                        f"<sip:{USERNAME}@{DOMAIN}>;tag="
                        f"{secrets.token_hex(4)}"
                    ),
                    to_value=f"<sip:{DOMAIN}>",
                )
                client.send(port, wire)
                response = client.receive()
                expect_status(response, 200)
                return
            except (OSError, RuntimeError):
                time.sleep(0.05)
        fail("Rivulet SIP listeners did not become ready")
    finally:
        client.close()


def run_udp_checks(
    port: int,
    report: dict[str, object],
) -> None:
    client = UdpClient()
    try:
        call_id = "udp-register-1@client.example.com"
        from_value = f"<sip:{USERNAME}@{DOMAIN}>;tag=udp-tag-1"
        to_register = f"<sip:{USERNAME}@{DOMAIN}>"
        contact = "<sip:alice@client.example.com>"

        request = build_request(
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-reg-1",
            cseq=1,
            call_id=call_id,
            from_value=from_value,
            to_value=to_register,
            extra_headers=[
                ("Contact", contact),
                ("Expires", "600"),
            ],
        )
        client.send(port, request)
        challenge = client.receive()
        expect_status(challenge, 401)
        challenge_count = len(headers_named(challenge, "WWW-Authenticate"))
        if challenge_count != 2:
            fail(f"expected SHA-256 and MD5 challenges, got {challenge_count}")

        auth1 = digest_authorization(
            challenge,
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            cnonce="udp-register-nonce",
            nc=1,
        )
        request = build_request(
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-reg-2",
            cseq=2,
            call_id=call_id,
            from_value=from_value,
            to_value=to_register,
            extra_headers=[
                ("Contact", contact),
                ("Expires", "600"),
                ("Authorization", auth1),
            ],
        )
        client.send(port, request)
        registered = client.receive()
        expect_status(registered, 200)
        if "expires=" not in header_one(registered, "Contact"):
            fail("REGISTER 200 lacks Contact expires parameter")

        auth2 = digest_authorization(
            challenge,
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            cnonce="udp-register-nonce",
            nc=2,
        )
        request = build_request(
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-reg-3",
            cseq=3,
            call_id=call_id,
            from_value=from_value,
            to_value=to_register,
            extra_headers=[("Authorization", auth2)],
        )
        client.send(port, request)
        queried = client.receive()
        expect_status(queried, 200)
        if len(headers_named(queried, "Contact")) != 1:
            fail("REGISTER query did not return the active binding")

        auth3 = digest_authorization(
            challenge,
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            cnonce="udp-register-nonce",
            nc=3,
        )
        request = build_request(
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-reg-4",
            cseq=4,
            call_id=call_id,
            from_value=from_value,
            to_value=to_register,
            extra_headers=[
                ("Contact", "<sip:alice@client.example.com>;expires=0"),
                ("Authorization", auth3),
            ],
        )
        client.send(port, request)
        removed = client.receive()
        expect_status(removed, 200)
        if headers_named(removed, "Contact"):
            fail("REGISTER removal still returned a binding")

        message_call_id = "udp-message-1@client.example.com"
        request = build_request(
            method="MESSAGE",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-msg-1",
            cseq=1,
            call_id=message_call_id,
            from_value=f"<sip:{USERNAME}@{DOMAIN}>;tag=udp-msg-tag",
            to_value=f"<sip:bob@{DOMAIN}>",
            body=b"loopback message",
            content_type="text/plain",
        )
        client.send(port, request)
        message_challenge = client.receive()
        expect_status(message_challenge, 401)
        message_auth = digest_authorization(
            message_challenge,
            method="MESSAGE",
            request_uri=f"sip:{DOMAIN}",
            cnonce="udp-message-nonce",
            nc=1,
        )
        request = build_request(
            method="MESSAGE",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-msg-2",
            cseq=2,
            call_id=message_call_id,
            from_value=f"<sip:{USERNAME}@{DOMAIN}>;tag=udp-msg-tag",
            to_value=f"<sip:bob@{DOMAIN}>",
            extra_headers=[("Authorization", message_auth)],
            body=b"loopback message",
            content_type="text/plain",
        )
        client.send(port, request)
        message_ok = client.receive()
        expect_status(message_ok, 200)

        invite_call_id = "udp-invite-1@client.example.com"
        invite_from = f"<sip:{USERNAME}@{DOMAIN}>;tag=udp-invite-tag"
        invite_to = f"<sip:bob@{DOMAIN}>"
        invite_contact = "<sip:alice@client.example.com>"
        request = build_request(
            method="INVITE",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-invite-1",
            cseq=1,
            call_id=invite_call_id,
            from_value=invite_from,
            to_value=invite_to,
            extra_headers=[("Contact", invite_contact)],
        )
        client.send(port, request)
        invite_challenge = client.receive()
        expect_status(invite_challenge, 401)
        challenge_to = header_one(invite_challenge, "To")
        ack_401 = build_request(
            method="ACK",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-invite-1",
            cseq=1,
            call_id=invite_call_id,
            from_value=invite_from,
            to_value=challenge_to,
        )
        client.send(port, ack_401)
        client.expect_no_datagram()

        invite_auth = digest_authorization(
            invite_challenge,
            method="INVITE",
            request_uri=f"sip:{DOMAIN}",
            cnonce="udp-invite-nonce",
            nc=1,
        )
        request = build_request(
            method="INVITE",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKudp-invite-2",
            cseq=2,
            call_id=invite_call_id,
            from_value=invite_from,
            to_value=invite_to,
            extra_headers=[
                ("Contact", invite_contact),
                ("Authorization", invite_auth),
            ],
        )
        client.send(port, request)
        first = client.receive()
        expect_status(first, 100)
        invite_ok = client.receive()
        expect_status(invite_ok, 200)
        contact_uri = header_one(invite_ok, "Contact").strip("<>")
        response_to = header_one(invite_ok, "To")

        ack_200 = build_request(
            method="ACK",
            request_uri=contact_uri,
            branch="z9hG4bKudp-ack-2",
            cseq=2,
            call_id=invite_call_id,
            from_value=invite_from,
            to_value=response_to,
        )
        client.send(port, ack_200)
        client.expect_no_datagram()

        bye = build_request(
            method="BYE",
            request_uri=contact_uri,
            branch="z9hG4bKudp-bye-3",
            cseq=3,
            call_id=invite_call_id,
            from_value=invite_from,
            to_value=response_to,
        )
        client.send(port, bye)
        bye_ok = client.receive()
        expect_status(bye_ok, 200)

        report["udp"] = {
            "challenges": challenge_count,
            "register": "401/200/query/remove",
            "message": "401/200",
            "invite": "401/ACK/100/200/ACK/BYE-200",
            "digest": "SHA-256 qop=auth",
        }
    finally:
        client.close()


def run_tcp_checks(
    port: int,
    report: dict[str, object],
) -> None:
    client = TcpClient(port)
    try:
        call_id = "tcp-register-1@client.example.com"
        from_value = f"<sip:{USERNAME}@{DOMAIN}>;tag=tcp-tag-1"
        to_register = f"<sip:{USERNAME}@{DOMAIN}>"
        contact = "<sip:alice@client.example.com>"
        request = build_request(
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKtcp-reg-1",
            cseq=1,
            call_id=call_id,
            from_value=from_value,
            to_value=to_register,
            transport="TCP",
            extra_headers=[
                ("Contact", contact),
                ("Expires", "600"),
            ],
        )
        client.send_fragmented(request)
        challenge = client.receive()
        expect_status(challenge, 401)

        auth = digest_authorization(
            challenge,
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            cnonce="tcp-register-nonce",
            nc=1,
        )
        register = build_request(
            method="REGISTER",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKtcp-reg-2",
            cseq=2,
            call_id=call_id,
            from_value=from_value,
            to_value=to_register,
            transport="TCP",
            extra_headers=[
                ("Contact", contact),
                ("Expires", "600"),
                ("Authorization", auth),
            ],
        )
        options = build_request(
            method="OPTIONS",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKtcp-options-1",
            cseq=1,
            call_id="tcp-options-1@client.example.com",
            from_value=f"<sip:{USERNAME}@{DOMAIN}>;tag=tcp-opt",
            to_value=f"<sip:{DOMAIN}>",
            transport="TCP",
        )
        client.send(register + options)
        register_ok = client.receive()
        expect_status(register_ok, 200)
        options_ok = client.receive()
        expect_status(options_ok, 200)
        if "MESSAGE" not in header_one(options_ok, "Allow"):
            fail("OPTIONS Allow does not list MESSAGE")

        message_auth = digest_authorization(
            challenge,
            method="MESSAGE",
            request_uri=f"sip:{DOMAIN}",
            cnonce="tcp-message-nonce",
            nc=1,
        )
        message = build_request(
            method="MESSAGE",
            request_uri=f"sip:{DOMAIN}",
            branch="z9hG4bKtcp-msg-1",
            cseq=1,
            call_id="tcp-message-1@client.example.com",
            from_value=f"<sip:{USERNAME}@{DOMAIN}>;tag=tcp-msg",
            to_value=f"<sip:bob@{DOMAIN}>",
            transport="TCP",
            extra_headers=[("Authorization", message_auth)],
            body=b"tcp loopback message",
            content_type="text/plain",
        )
        client.send(message)
        message_ok = client.receive()
        expect_status(message_ok, 200)

        report["tcp"] = {
            "fragmented_register": "401/200",
            "pipelined_options": "200",
            "message": "200",
        }
    finally:
        client.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--binary",
        type=pathlib.Path,
        default=DEFAULT_BINARY,
    )
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.exists():
        fail(f"Rivulet binary not found: {binary}; run zig build first")

    port = reserve_dual_port()
    report: dict[str, object] = {
        "ok": False,
        "bind": f"127.0.0.1:{port}",
        "external_network": False,
    }
    process: subprocess.Popen[str] | None = None
    with tempfile.TemporaryDirectory(prefix="rivulet-sip-interop-") as tmp:
        config_path = pathlib.Path(tmp) / "config.json"
        try:
            process = start_server(binary, port, config_path)
            wait_until_ready(process, port)
            run_udp_checks(port, report)
            run_tcp_checks(port, report)
            report["ok"] = True
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5.0)
            if process is not None and process.stdout is not None:
                output = process.stdout.read()
                if not report["ok"] and output:
                    report["server_output"] = output[-4000:]
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
