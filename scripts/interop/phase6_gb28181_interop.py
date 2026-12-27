#!/usr/bin/env python3
"""Loopback GB28181 signaling checks for Rivulet Phase 6.

This development-only harness uses the Python standard library and the native
Rivulet CLI. It verifies 10-digit GB28181 SIP domain registration, registered
same-source MESSAGE policy, MANSCDP Keepalive, Catalog and DeviceInfo XML,
error responses and published lifecycle metrics. No media path or ONVIF code
is exercised.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import pathlib
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

from phase6_sip_interop import (
    DEFAULT_BINARY,
    UdpClient,
    build_request,
    choose_sha256_challenge,
    expect_status,
    headers_named,
)


DEVICE_ID = "34020000001320000001"
PLATFORM_ID = "34020000002000000001"
DOMAIN = "3402000000"
PASSWORD = "secret"


def fail(message: str) -> None:
    raise RuntimeError(message)


def free_port(sock_type: int) -> int:
    sock = socket.socket(socket.AF_INET, sock_type)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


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
        f"{DEVICE_ID}:{realm}:{PASSWORD}".encode()
    ).hexdigest()
    ha2 = hashlib.sha256(
        f"{method}:{request_uri}".encode()
    ).hexdigest()
    digest_response = hashlib.sha256(
        f"{ha1}:{nonce}:{nc_text}:{cnonce}:auth:{ha2}".encode()
    ).hexdigest()
    fields = [
        f'username="{DEVICE_ID}"',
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


def start_server(
    binary: pathlib.Path,
    sip_port: int,
    control_port: int,
    token: str,
    config_path: pathlib.Path,
) -> subprocess.Popen[str]:
    config = {
        "schema_version": 1,
        "server": {"id": "rivulet-gb28181-interop"},
        "control": {
            "enabled": True,
            "listen": f"127.0.0.1:{control_port}",
            "auth_token": token,
        },
        "audit": {"enabled": False},
        "sip": {
            "enabled": True,
            "udp_listen": f"127.0.0.1:{sip_port}",
            "tcp_listen": "",
            "domain": DOMAIN,
            "realm": DOMAIN,
            "credentials": [
                {"username": DEVICE_ID, "password": PASSWORD}
            ],
            "nonce_ttl_seconds": 300,
            "minimum_expires_seconds": 60,
            "default_expires_seconds": 3600,
            "maximum_expires_seconds": 3600,
            "maximum_message_size": 16384,
        },
        "gb28181": {
            "enabled": True,
            "platform_id": PLATFORM_ID,
            "keepalive_timeout_seconds": 30,
            "maximum_devices": 8,
            "maximum_catalog_items_per_device": 8,
            "maximum_field_bytes": 128,
        },
    }
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return subprocess.Popen(
        [str(binary), "--config", str(config_path), "--serve"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def scrape_metrics(port: int, token: str) -> dict[str, float]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
    try:
        connection.request(
            "GET",
            "/v0/metrics",
            headers={"Authorization": f"Bearer {token}"},
        )
        response = connection.getresponse()
        body = response.read().decode("utf-8")
    finally:
        connection.close()
    if response.status != 200:
        fail(f"metrics scrape returned HTTP {response.status}")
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
    return values


def wait_for_control(
    process: subprocess.Popen[str],
    port: int,
    token: str,
) -> dict[str, float]:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output = process.stdout.read() if process.stdout else ""
            fail(f"Rivulet exited before readiness:\n{output}")
        try:
            return scrape_metrics(port, token)
        except OSError:
            time.sleep(0.05)
    fail("GB28181 interop control endpoint did not become ready")
    raise AssertionError


def expect_metric(
    values: dict[str, float],
    name: str,
    expected: float,
) -> None:
    actual = values.get(name)
    if actual != expected:
        fail(f"metric {name}: expected {expected}, got {actual}")


def receive_platform_query(
    client: UdpClient,
    expected_command: str,
) -> dict[str, object]:
    query = client.receive()
    if query["status"] is not None:
        fail(f"expected platform query, got {query['start_line']!r}")
    parts = query["start_line"].split(" ", 2)
    if len(parts) < 2 or parts[0] != "MESSAGE":
        fail(f"unexpected platform request: {query['start_line']!r}")
    body = query["body"].decode("utf-8", errors="replace")
    if f"<CmdType>{expected_command}</CmdType>" not in body:
        fail(f"platform query body lacks {expected_command}: {body!r}")
    if DEVICE_ID not in parts[1] or DOMAIN not in parts[1]:
        fail(f"platform query request URI mismatch: {parts[1]!r}")
    return query


def acknowledge_query(
    client: UdpClient,
    port: int,
    query: dict[str, object],
) -> None:
    lines = ["SIP/2.0 200 OK"]
    for name, value in query["headers"]:
        lower = name.lower()
        if lower not in ("via", "from", "to", "call-id", "cseq"):
            continue
        if lower == "to" and ";tag=" not in value.lower():
            value = f"{value};tag=gb-device-query"
        lines.append(f"{name}: {value}")
    lines.append("Content-Length: 0")
    client.send(port, ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))


def send_message(
    client: UdpClient,
    port: int,
    *,
    call_id: str,
    branch: str,
    body: str,
    content_type: str,
    to_user: str = PLATFORM_ID,
) -> dict[str, object]:
    wire = build_request(
        method="MESSAGE",
        request_uri=f"sip:{to_user}@{DOMAIN}",
        branch=branch,
        cseq=1,
        call_id=call_id,
        from_value=f"<sip:{DEVICE_ID}@{DOMAIN}>;tag=gb-device-tag",
        to_value=f"<sip:{to_user}@{DOMAIN}>",
        extra_headers=[],
        body=body.encode("utf-8"),
        content_type=content_type,
    )
    client.send(port, wire)
    return client.receive()


def run_checks(
    binary: pathlib.Path,
    sip_port: int,
    control_port: int,
    token: str,
    sipp: str | None,
) -> dict[str, object]:
    process: subprocess.Popen[str] | None = None
    report: dict[str, object] = {
        "ok": False,
        "external_network": False,
        "sip_bind": f"127.0.0.1:{sip_port}",
        "control_bind": f"127.0.0.1:{control_port}",
    }
    client = UdpClient()
    unregistered_client = UdpClient()
    try:
        with tempfile.TemporaryDirectory(
            prefix="rivulet-gb28181-interop-"
        ) as tmp:
            config_path = pathlib.Path(tmp) / "config.json"
            process = start_server(
                binary,
                sip_port,
                control_port,
                token,
                config_path,
            )
            wait_for_control(process, control_port, token)
            client_port = client.socket.getsockname()[1]
            contact = f"<sip:{DEVICE_ID}@127.0.0.1:{client_port}>"
            from_value = f"<sip:{DEVICE_ID}@{DOMAIN}>;tag=gb-register-tag"
            to_value = f"<sip:{DEVICE_ID}@{DOMAIN}>"
            register_uri = f"sip:{DOMAIN}"
            register_call_id = "gb-register@device"
            register = build_request(
                method="REGISTER",
                request_uri=register_uri,
                branch="z9hG4bKgb-reg-1",
                cseq=1,
                call_id=register_call_id,
                from_value=from_value,
                to_value=to_value,
                extra_headers=[
                    ("Contact", contact),
                    ("Expires", "3600"),
                ],
            )
            client.send(sip_port, register)
            challenge = client.receive()
            expect_status(challenge, 401)
            if len(headers_named(challenge, "WWW-Authenticate")) != 2:
                fail("GB28181 REGISTER did not return two Digest challenges")

            authorization = digest_authorization(
                challenge,
                method="REGISTER",
                request_uri=register_uri,
                cnonce="gb-register-nonce",
                nc=1,
            )
            authenticated = build_request(
                method="REGISTER",
                request_uri=register_uri,
                branch="z9hG4bKgb-reg-2",
                cseq=2,
                call_id=register_call_id,
                from_value=from_value,
                to_value=to_value,
                extra_headers=[
                    ("Contact", contact),
                    ("Expires", "3600"),
                    ("Authorization", authorization),
                ],
            )
            client.send(sip_port, authenticated)
            registered = client.receive()
            expect_status(registered, 200)

            keepalive = (
                '<?xml version="1.0" encoding="GB2312"?>'
                "<Notify><CmdType>Keepalive</CmdType><SN>1</SN>"
                f"<DeviceID>{DEVICE_ID}</DeviceID><Status>OK</Status>"
                "</Notify>"
            )
            response = send_message(
                client,
                sip_port,
                call_id="gb-keepalive@device",
                branch="z9hG4bKgb-keepalive-1",
                body=keepalive,
                content_type="Application/MANSCDP+xml",
            )
            expect_status(response, 200)
            metrics = scrape_metrics(control_port, token)
            expect_metric(metrics, "rivulet_gb28181_devices", 1)
            expect_metric(metrics, "rivulet_gb28181_online_devices", 1)
            expect_metric(metrics, "rivulet_gb28181_keepalives_total", 1)
            catalog_query = receive_platform_query(client, "Catalog")
            acknowledge_query(client, sip_port, catalog_query)
            metrics = scrape_metrics(control_port, token)
            expect_metric(
                metrics,
                "rivulet_gb28181_catalog_queries_sent_total",
                1,
            )

            catalog = (
                "<Response><CmdType>Catalog</CmdType><SN>2</SN>"
                f"<DeviceID>{DEVICE_ID}</DeviceID><SumNum>2</SumNum>"
                '<DeviceList Num="2">'
                "<Item><DeviceID>34020000001320000002</DeviceID>"
                "<Name>Gate &amp; Yard</Name>"
                "<Manufacturer>Acme</Manufacturer><Model>Cam-1</Model>"
                "<Status>ON</Status></Item>"
                "<Item><DeviceID>34020000001320000003</DeviceID>"
                "<Name>Lobby</Name>"
                "<Manufacturer>Acme</Manufacturer><Model>Cam-2</Model>"
                "<Status>OFF</Status></Item>"
                "</DeviceList></Response>"
            )
            response = send_message(
                client,
                sip_port,
                call_id="gb-catalog@device",
                branch="z9hG4bKgb-catalog-1",
                body=catalog,
                content_type="application/manscdp+xml; charset=GB2312",
            )
            expect_status(response, 200)
            metrics = scrape_metrics(control_port, token)
            expect_metric(metrics, "rivulet_gb28181_catalog_items", 2)
            expect_metric(
                metrics,
                "rivulet_gb28181_catalog_responses_total",
                1,
            )
            device_info_query = receive_platform_query(
                client,
                "DeviceInfo",
            )
            acknowledge_query(client, sip_port, device_info_query)
            metrics = scrape_metrics(control_port, token)
            expect_metric(
                metrics,
                "rivulet_gb28181_device_info_queries_sent_total",
                1,
            )

            device_info = (
                "<Response><CmdType>DeviceInfo</CmdType><SN>3</SN>"
                f"<DeviceID>{DEVICE_ID}</DeviceID><Result>OK</Result>"
                "<DeviceName>Edge Camera</DeviceName>"
                "<Manufacturer>Acme</Manufacturer><Model>Cam-1</Model>"
                "<Firmware>1.2.3</Firmware><Channel>2</Channel>"
                "</Response>"
            )
            response = send_message(
                client,
                sip_port,
                call_id="gb-device-info@device",
                branch="z9hG4bKgb-device-info-1",
                body=device_info,
                content_type="application/manscdp+xml",
            )
            expect_status(response, 200)
            metrics = scrape_metrics(control_port, token)
            expect_metric(
                metrics,
                "rivulet_gb28181_device_info_responses_total",
                1,
            )

            mismatched = keepalive.replace(
                DEVICE_ID,
                "34020000001320000009",
            )
            response = send_message(
                client,
                sip_port,
                call_id="gb-mismatch@device",
                branch="z9hG4bKgb-mismatch-1",
                body=mismatched,
                content_type="application/manscdp+xml",
            )
            expect_status(response, 400)

            response = send_message(
                client,
                sip_port,
                call_id="gb-content-type@device",
                branch="z9hG4bKgb-content-type-1",
                body=keepalive,
                content_type="text/plain",
            )
            expect_status(response, 415)

            unregistered = build_request(
                method="MESSAGE",
                request_uri=f"sip:{PLATFORM_ID}@{DOMAIN}",
                branch="z9hG4bKgb-unregistered-1",
                cseq=1,
                call_id="gb-unregistered@device",
                from_value=f"<sip:{DEVICE_ID}@{DOMAIN}>;tag=other-device",
                to_value=f"<sip:{PLATFORM_ID}@{DOMAIN}>",
                extra_headers=[],
                body=keepalive.encode("utf-8"),
                content_type="application/manscdp+xml",
            )
            unregistered_client.send(sip_port, unregistered)
            unregistered_response = unregistered_client.receive()
            expect_status(unregistered_response, 401)

            metrics = scrape_metrics(control_port, token)
            expect_metric(
                metrics,
                "rivulet_gb28181_rejected_messages_total",
                2,
            )
            if sipp:
                sipp_log = pathlib.Path(tmp) / "sipp-gb28181.log"
                scenario_path = (
                    pathlib.Path(__file__).resolve().parent
                    / "sipp"
                    / "gb28181_register_keepalive.xml"
                )
                command = [
                    sipp,
                    f"127.0.0.1:{sip_port}",
                    "-sf",
                    str(scenario_path),
                    "-i",
                    "127.0.0.1",
                    "-m",
                    "1",
                    "-timeout",
                    "5s",
                    "-timeout_error",
                    "-nostdin",
                    "-auth_uri",
                    DOMAIN,
                    "-trace_msg",
                    "-message_file",
                    str(sipp_log),
                ]
                sipp_proc = subprocess.run(
                    command,
                    cwd=tmp,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if sipp_proc.returncode != 0:
                    fail(
                        "SIPp GB28181 scenario failed:\n"
                        + sipp_proc.stdout[-3000:]
                    )
                sipp_trace = sipp_log.read_text(errors="replace")
                for required in (
                    "SIP/2.0 401 ",
                    "SIP/2.0 200 ",
                    "Authorization: Digest",
                    "algorithm=SHA-256",
                    "<CmdType>Keepalive</CmdType>",
                ):
                    if required not in sipp_trace:
                        fail(f"SIPp GB28181 trace lacks {required!r}")
                metrics = scrape_metrics(control_port, token)
                expect_metric(metrics, "rivulet_gb28181_devices", 1)
                expect_metric(metrics, "rivulet_gb28181_keepalives_total", 2)
                report["sipp"] = {
                    "ok": True,
                    "exit_code": sipp_proc.returncode,
                    "numeric_domain": DOMAIN,
                    "sha256_digest": True,
                    "keepalive_message": True,
                    "keepalives_metric": 2,
                }
            report.update({
                "registration": "401/200 over numeric GB28181 domain",
                "keepalive": "same-source no-digest MESSAGE accepted",
                "queries": "Catalog and DeviceInfo SIP MESSAGE queries received",
                "catalog_items": 2,
                "device_info": "accepted",
                "errors": "mismatched 400, content-type 415, unregistered 401",
                "metrics": {
                    "devices": 1,
                    "online_devices": 1,
                    "catalog_items": 2,
                    "keepalives_total": 1,
                    "catalog_responses_total": 1,
                    "device_info_responses_total": 1,
                    "catalog_queries_sent_total": 1,
                    "device_info_queries_sent_total": 1,
                    "rejected_messages_total": 2,
                },
            })
            report["ok"] = True
    finally:
        client.close()
        unregistered_client.close()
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
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, default=DEFAULT_BINARY)
    parser.add_argument("--sipp", default=shutil.which("sipp"))
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.exists():
        fail(f"Rivulet binary not found: {binary}; run zig build first")
    sip_port = free_port(socket.SOCK_DGRAM)
    control_port = free_port(socket.SOCK_STREAM)
    token = secrets.token_hex(16)
    report = run_checks(
        binary,
        sip_port,
        control_port,
        token,
        str(args.sipp) if args.sipp else None,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
