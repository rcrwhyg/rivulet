#!/usr/bin/env python3
"""Loopback ONVIF Profile S/Discovery/Stream URI checks for Rivulet.

This development-only harness starts the native Rivulet CLI on local loopback
ports, sends WS-Discovery Probe datagrams, exercises the bounded ONVIF Device
and Media SOAP subset with HTTP Digest and WS-Security UsernameToken, and
checks the published metrics. It never uses external networks or a browser.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import http.client
import json
import pathlib
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BINARY = ROOT / "zig-out/bin/rivulet"
DEVICE_UUID = "urn:uuid:11111111-2222-4333-8444-555555555555"
DEVICE_NAME = "Rivulet & Test"
STREAM_URI = "rtsp://127.0.0.1:8554/live"
PROFILE_TOKEN = "profile_main"
PROFILE_NAME = "Rivulet Main"
USERNAME = "admin"
PASSWORD = "secret"
REALM = "rivulet"

NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "a": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    "d": "http://schemas.xmlsoap.org/ws/2005/04/discovery",
    "dn": "http://www.onvif.org/ver10/network/wsdl",
    "tds": "http://www.onvif.org/ver10/device/wsdl",
    "trt": "http://www.onvif.org/ver10/media/wsdl",
    "tt": "http://www.onvif.org/ver10/schema",
    "ter": "http://www.onvif.org/ver10/error",
    "wsse": (
        "http://docs.oasis-open.org/wss/2004/01/"
        "oasis-200401-wss-wssecurity-secext-1.0.xsd"
    ),
    "wsu": (
        "http://docs.oasis-open.org/wss/2004/01/"
        "oasis-200401-wss-wssecurity-utility-1.0.xsd"
    ),
}

SOAP_CONTENT_TYPE = "application/soap+xml; charset=utf-8"
MEDIA_PATH = "/onvif/media_service"
DEVICE_PATH = "/onvif/device_service"
WSSE_PASSWORD_DIGEST = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
)
WSSE_BASE64 = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-soap-message-security-1.0#Base64Binary"
)


def fail(message: str) -> None:
    raise RuntimeError(message)


def free_port(sock_type: int) -> int:
    sock = socket.socket(socket.AF_INET, sock_type)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def envelope(body: str, header: str = "") -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
        'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
        'xmlns:tt="http://www.onvif.org/ver10/schema" '
        'xmlns:wsse="'
        + NS["wsse"]
        + '" xmlns:wsu="'
        + NS["wsu"]
        + '">'
        + (f"<s:Header>{header}</s:Header>" if header else "")
        + f"<s:Body>{body}</s:Body></s:Envelope>"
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


def start_server(
    binary: pathlib.Path,
    config_path: pathlib.Path,
    http_port: int,
    control_port: int,
    discovery_port: int,
    token: str,
) -> subprocess.Popen[str]:
    config = {
        "schema_version": 1,
        "server": {"id": "rivulet-onvif-interop"},
        "control": {
            "enabled": True,
            "listen": f"127.0.0.1:{control_port}",
            "auth_token": token,
        },
        "audit": {"enabled": False},
        "onvif": {
            "enabled": True,
            "http_listen": f"127.0.0.1:{http_port}",
            "advertised_host": "127.0.0.1",
            "discovery_enabled": True,
            "discovery_listen": f"127.0.0.1:{discovery_port}",
            "discovery_group": "",
            "device_uuid": DEVICE_UUID,
            "device_name": DEVICE_NAME,
            "stream_uri": STREAM_URI,
            "profile_token": PROFILE_TOKEN,
            "profile_name": PROFILE_NAME,
            "width": 640,
            "height": 480,
            "frame_rate": 15,
            "bitrate_kbps": 1000,
            "gop_length": 30,
            "username": USERNAME,
            "password": PASSWORD,
            "realm": REALM,
            "nonce_ttl_seconds": 300,
            "replay_ttl_seconds": 300,
            "maximum_nonces": 64,
            "maximum_replay_records": 256,
            "maximum_message_bytes": 65536,
        },
    }
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return subprocess.Popen(
        [str(binary), "--config", str(config_path), "--serve"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def wait_for_metrics(
    process: subprocess.Popen[str],
    port: int,
    token: str,
) -> dict[str, float]:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output = process.stdout.read() if process.stdout else ""
            fail(f"Rivulet exited before ONVIF readiness:\n{output}")
        try:
            return scrape_metrics(port, token)
        except OSError:
            time.sleep(0.05)
    fail("ONVIF interop control endpoint did not become ready")
    raise AssertionError


def soap_post(
    port: int,
    path: str,
    body: str,
    authorization: str | None = None,
) -> tuple[int, dict[str, list[str]], str]:
    headers = {"Content-Type": SOAP_CONTENT_TYPE}
    if authorization is not None:
        headers["Authorization"] = authorization
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
    try:
        connection.request("POST", path, body=body.encode("utf-8"), headers=headers)
        response = connection.getresponse()
        response_body = response.read().decode("utf-8", errors="replace")
        response_headers: dict[str, list[str]] = {}
        for name, value in response.getheaders():
            response_headers.setdefault(name.lower(), []).append(value)
        return response.status, response_headers, response_body
    finally:
        connection.close()


def parse_xml(body: str) -> ET.Element:
    try:
        return ET.fromstring(body)
    except ET.ParseError as error:
        fail(f"invalid XML in response: {error}: {body!r}")
    raise AssertionError


def text_at(root: ET.Element, path: str) -> str:
    node = root.find(path, NS)
    if node is None or node.text is None:
        fail(f"missing XML element {path}")
    return node.text


def parse_digest_challenge(header: str) -> dict[str, str]:
    if not header.lower().startswith("digest "):
        fail(f"unexpected Digest challenge: {header!r}")
    result: dict[str, str] = {}
    pattern = re.compile(r'([A-Za-z]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))')
    for match in pattern.finditer(header[len("Digest ") :]):
        value = match.group(2) if match.group(2) is not None else match.group(3)
        result[match.group(1).lower()] = value
    return result


def choose_challenge(headers: dict[str, list[str]], algorithm: str) -> dict[str, str]:
    challenges = headers.get("www-authenticate", [])
    for header in challenges:
        if f"algorithm={algorithm}" in header:
            return parse_digest_challenge(header)
    fail(f"missing {algorithm} Digest challenge in {challenges!r}")
    raise AssertionError


def digest_authorization(
    challenge: dict[str, str],
    algorithm: str,
    target: str,
    nc: str = "00000001",
    cnonce: str = "rivuletcnonce",
) -> str:
    hash_fn = hashlib.md5 if algorithm == "MD5" else hashlib.sha256
    realm = challenge["realm"]
    nonce = challenge["nonce"]
    opaque = challenge.get("opaque")
    ha1 = hash_fn(
        f"{USERNAME}:{realm}:{PASSWORD}".encode("utf-8")
    ).hexdigest()
    ha2 = hash_fn(f"POST:{target}".encode("utf-8")).hexdigest()
    response = hash_fn(
        f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode("utf-8")
    ).hexdigest()
    fields = [
        f'username="{USERNAME}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{target}"',
        f"algorithm={algorithm}",
        f'response="{response}"',
        "qop=auth",
        f"nc={nc}",
        f'cnonce="{cnonce}"',
    ]
    if opaque is not None:
        fields.append(f'opaque="{opaque}"')
    return "Digest " + ", ".join(fields)


def authorized_post(
    port: int,
    path: str,
    body: str,
    algorithm: str = "MD5",
) -> tuple[int, dict[str, list[str]], str]:
    status, headers, response_body = soap_post(port, path, body)
    if status != 401:
        return status, headers, response_body
    challenge = choose_challenge(headers, algorithm)
    authorization = digest_authorization(challenge, algorithm, path)
    return soap_post(port, path, body, authorization=authorization)


def check_discovery(discovery_port: int, http_port: int) -> None:
    probe_id = "urn:uuid:10000000-0000-4000-8000-000000000001"
    probe = envelope(
        "<d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types>"
        "<d:Scopes>onvif://www.onvif.org/hardware</d:Scopes></d:Probe>",
        header=(
            "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe"
            "</a:Action>"
            f"<a:MessageID>{probe_id}</a:MessageID>"
        ),
    )
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(2.0)
    try:
        client.sendto(probe.encode("utf-8"), ("127.0.0.1", discovery_port))
        data, _ = client.recvfrom(65_535)
    except socket.timeout:
        fail("WS-Discovery Probe received no ProbeMatches")
    finally:
        client.close()
    root = parse_xml(data.decode("utf-8", errors="replace"))
    if text_at(root, "s:Header/a:Action") != NS["d"] + "/ProbeMatches":
        fail("unexpected WS-Discovery Action")
    if text_at(root, "s:Header/a:RelatesTo") != probe_id:
        fail("WS-Discovery RelatesTo does not match Probe MessageID")
    if text_at(root, "s:Header/a:To") != NS["a"] + "/role/anonymous":
        fail("ProbeMatches To is not the WS-Addressing anonymous URI")
    sequence = root.find("s:Header/d:AppSequence", NS)
    if sequence is None:
        fail("ProbeMatches lacks d:AppSequence")
    if not sequence.attrib.get("InstanceId") or not sequence.attrib.get(
        "MessageNumber"
    ):
        fail("ProbeMatches AppSequence attributes are incomplete")
    match = root.find("s:Body/d:ProbeMatches/d:ProbeMatch", NS)
    if match is None:
        fail("ProbeMatches response lacks ProbeMatch")
    if text_at(match, "a:EndpointReference/a:Address") != DEVICE_UUID:
        fail("ProbeMatch endpoint UUID mismatch")
    if text_at(match, "d:MetadataVersion") != "1":
        fail("ProbeMatch MetadataVersion mismatch")
    xaddrs = text_at(match, "d:XAddrs")
    expected_xaddr = f"http://127.0.0.1:{http_port}{DEVICE_PATH}"
    if expected_xaddr not in xaddrs:
        fail(f"ProbeMatch XAddrs mismatch: {xaddrs!r}")
    scopes = text_at(match, "d:Scopes")
    if "onvif://www.onvif.org/Profile/Streaming" not in scopes:
        fail("ProbeMatch scopes lack Profile/Streaming")
    if "Rivulet%20%26%20Test" not in scopes:
        fail("ProbeMatch scopes lack percent-encoded device name")

    wrong_namespace = envelope(
        "<d:Probe><d:Types>trt:NetworkVideoTransmitter</d:Types></d:Probe>",
        header=(
            "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe"
            "</a:Action>"
            "<a:MessageID>urn:uuid:wrong-namespace</a:MessageID>"
        ),
    )
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(0.3)
    try:
        client.sendto(
            wrong_namespace.encode("utf-8"),
            ("127.0.0.1", discovery_port),
        )
        try:
            client.recvfrom(65_535)
            fail("Probe with wrong QName namespace unexpectedly matched")
        except socket.timeout:
            pass
    finally:
        client.close()


def check_capabilities(http_port: int) -> None:
    get_capabilities = envelope("<tds:GetCapabilities/>")
    status, _, response_body = soap_post(http_port, DEVICE_PATH, get_capabilities)
    if status != 200:
        fail(f"GetCapabilities failed with HTTP {status}: {response_body}")
    root = parse_xml(response_body)
    device_xaddr = (
        "http://127.0.0.1:"
        f"{http_port}{DEVICE_PATH}"
    )
    media_xaddr = "http://127.0.0.1:" f"{http_port}{MEDIA_PATH}"
    capabilities = root.find(
        "s:Body/tds:GetCapabilitiesResponse/tds:Capabilities",
        NS,
    )
    if capabilities is None:
        fail("GetCapabilities response lacks Capabilities")
    if text_at(capabilities, "tt:Device/tt:XAddr") != device_xaddr:
        fail("GetCapabilities Device XAddr mismatch")
    if text_at(capabilities, "tt:Media/tt:XAddr") != media_xaddr:
        fail("GetCapabilities Media XAddr mismatch")

    media_only = envelope(
        "<tds:GetCapabilities><tds:Category>Media</tds:Category>"
        "</tds:GetCapabilities>"
    )
    status, _, response_body = soap_post(http_port, DEVICE_PATH, media_only)
    if status != 200:
        fail(f"GetCapabilities Category=Media failed with HTTP {status}")
    root = parse_xml(response_body)
    capabilities = root.find(
        "s:Body/tds:GetCapabilitiesResponse/tds:Capabilities",
        NS,
    )
    if capabilities is None:
        fail("Category=Media response lacks Capabilities")
    if capabilities.find("tt:Device", NS) is not None:
        fail("Category=Media response unexpectedly includes Device")
    if capabilities.find("tt:Media", NS) is None:
        fail("Category=Media response lacks Media")

    unsupported = envelope(
        "<tds:GetCapabilities><tds:Category>Events</tds:Category>"
        "</tds:GetCapabilities>"
    )
    status, _, response_body = soap_post(http_port, DEVICE_PATH, unsupported)
    if status != 500 or "ter:NoSuchService" not in response_body:
        fail("unsupported GetCapabilities category was not rejected")

    services = envelope(
        "<tds:GetServices><tds:IncludeCapability>false</tds:IncludeCapability>"
        "</tds:GetServices>"
    )
    status, _, response_body = soap_post(http_port, DEVICE_PATH, services)
    if status != 200:
        fail(f"GetServices failed with HTTP {status}")
    root = parse_xml(response_body)
    service_nodes = root.findall(
        "s:Body/tds:GetServicesResponse/tds:Service",
        NS,
    )
    if len(service_nodes) != 2:
        fail(f"GetServices returned {len(service_nodes)} services, expected 2")
    for service in service_nodes:
        version = service.find("tds:Version", NS)
        if version is None or version.find("tt:Major", NS) is None:
            fail("GetServices service lacks Version")
        if service.find("tds:Capabilities", NS) is not None:
            fail("GetServices false unexpectedly included Capabilities")

    services_with_capabilities = envelope(
        "<tds:GetServices><tds:IncludeCapability>1</tds:IncludeCapability>"
        "</tds:GetServices>"
    )
    status, _, response_body = soap_post(
        http_port,
        DEVICE_PATH,
        services_with_capabilities,
    )
    if status != 200:
        fail(f"GetServices IncludeCapability=1 failed with HTTP {status}")
    root = parse_xml(response_body)
    service_nodes = root.findall(
        "s:Body/tds:GetServicesResponse/tds:Service",
        NS,
    )
    if len(service_nodes) != 2:
        fail("GetServices IncludeCapability=1 service count mismatch")
    device_caps = service_nodes[0].find(
        "tds:Capabilities/tds:Capabilities",
        NS,
    )
    if device_caps is None:
        fail("GetServices device Capabilities wrapper is missing")
    security = device_caps.find("tds:Security", NS)
    if (
        security is None
        or security.attrib.get("HttpDigest") != "true"
        or security.attrib.get("UsernameToken") != "true"
        or security.attrib.get("HashingAlgorithms") != "MD5 SHA-256"
    ):
        fail("GetServices device Security capabilities mismatch")
    media_caps = service_nodes[1].find(
        "tds:Capabilities/trt:Capabilities",
        NS,
    )
    if media_caps is None:
        fail("GetServices media Capabilities wrapper is missing")
    profile_caps = media_caps.find("trt:ProfileCapabilities", NS)
    streaming_caps = media_caps.find("trt:StreamingCapabilities", NS)
    if (
        profile_caps is None
        or profile_caps.attrib.get("MaximumNumberOfProfiles") != "1"
        or streaming_caps is None
        or streaming_caps.attrib.get("RTP_RTSP_TCP") != "true"
    ):
        fail("GetServices media capabilities mismatch")

    for path, root_tag in (
        (DEVICE_PATH, "GetServiceCapabilitiesResponse"),
        (MEDIA_PATH, "GetServiceCapabilitiesResponse"),
    ):
        body = envelope(
            "<tds:GetServiceCapabilities/>"
            if path == DEVICE_PATH
            else "<trt:GetServiceCapabilities/>"
        )
        status, _, response_body = soap_post(http_port, path, body)
        if status != 200 or root_tag not in response_body:
            fail(f"GetServiceCapabilities failed for {path}: {status}")
        root = parse_xml(response_body)
        if path == DEVICE_PATH:
            caps = root.find(
                "s:Body/tds:GetServiceCapabilitiesResponse"
                "/tds:Capabilities",
                NS,
            )
            security = caps.find("tds:Security", NS) if caps is not None else None
            if (
                security is None
                or security.attrib.get("HttpDigest") != "true"
                or security.attrib.get("UsernameToken") != "true"
            ):
                fail("Device GetServiceCapabilities security mismatch")
        else:
            caps = root.find(
                "s:Body/trt:GetServiceCapabilitiesResponse"
                "/trt:Capabilities",
                NS,
            )
            streaming = (
                caps.find("trt:StreamingCapabilities", NS)
                if caps is not None
                else None
            )
            if (
                streaming is None
                or streaming.attrib.get("RTPMulticast") != "false"
                or streaming.attrib.get("RTP_RTSP_TCP") != "true"
            ):
                fail("Media GetServiceCapabilities streaming mismatch")


def check_profiles_and_stream_uri(http_port: int) -> None:
    get_profiles = envelope("<trt:GetProfiles/>")
    status, headers, response_body = soap_post(http_port, MEDIA_PATH, get_profiles)
    if status != 401:
        fail(f"GetProfiles without auth returned HTTP {status}, expected 401")
    challenges = headers.get("www-authenticate", [])
    if not any("algorithm=MD5" in value for value in challenges):
        fail("GetProfiles 401 lacks MD5 Digest challenge")
    if not any("algorithm=SHA-256" in value for value in challenges):
        fail("GetProfiles 401 lacks SHA-256 Digest challenge")

    for algorithm in ("MD5", "SHA-256"):
        status, _, response_body = authorized_post(
            http_port,
            MEDIA_PATH,
            get_profiles,
            algorithm=algorithm,
        )
        if status != 200:
            fail(f"GetProfiles with {algorithm} returned HTTP {status}")
        root = parse_xml(response_body)
        profile = root.find(
            "s:Body/trt:GetProfilesResponse/trt:Profiles",
            NS,
        )
        if profile is None:
            fail("GetProfiles response lacks Profiles")
        if profile.attrib.get("token") != PROFILE_TOKEN:
            fail("GetProfiles profile token mismatch")
        if profile.attrib.get("fixed") != "true":
            fail("GetProfiles profile fixed attribute must be true")
        if text_at(profile, "tt:Name") != PROFILE_NAME:
            fail("GetProfiles profile name mismatch")
        encoder = profile.find("tt:VideoEncoderConfiguration", NS)
        if encoder is None:
            fail("GetProfiles response lacks VideoEncoderConfiguration")
        if text_at(encoder, "tt:Encoding") != "H264":
            fail("GetProfiles encoding mismatch")
        if text_at(encoder, "tt:Resolution/tt:Width") != "640":
            fail("GetProfiles width mismatch")
        if text_at(encoder, "tt:Resolution/tt:Height") != "480":
            fail("GetProfiles height mismatch")
        if text_at(encoder, "tt:H264/tt:H264Profile") != "Main":
            fail("GetProfiles H264 profile mismatch")

    status, headers, _ = soap_post(http_port, MEDIA_PATH, get_profiles)
    if status != 401:
        fail("second unauthenticated GetProfiles did not challenge")
    challenge = choose_challenge(headers, "MD5")
    authorization = digest_authorization(challenge, "MD5", MEDIA_PATH)
    status, _, _ = soap_post(
        http_port,
        MEDIA_PATH,
        get_profiles,
        authorization=authorization,
    )
    if status != 200:
        fail("fresh MD5 Digest GetProfiles failed")
    status, _, _ = soap_post(
        http_port,
        MEDIA_PATH,
        get_profiles,
        authorization=authorization,
    )
    if status != 401:
        fail("replayed Digest Authorization was not rejected")

    stream_uri_body = envelope(
        "<trt:GetStreamUri>"
        "<trt:StreamSetup>"
        "<tt:Stream>RTP-Unicast</tt:Stream>"
        "<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport>"
        "</trt:StreamSetup>"
        f"<trt:ProfileToken>{PROFILE_TOKEN}</trt:ProfileToken>"
        "</trt:GetStreamUri>"
    )
    status, _, response_body = authorized_post(
        http_port,
        MEDIA_PATH,
        stream_uri_body,
    )
    if status != 200:
        fail(f"GetStreamUri failed with HTTP {status}: {response_body}")
    root = parse_xml(response_body)
    media_uri = root.find(
        "s:Body/trt:GetStreamUriResponse/trt:MediaUri",
        NS,
    )
    if media_uri is None:
        fail("GetStreamUri response lacks MediaUri")
    if text_at(media_uri, "tt:Uri") != STREAM_URI:
        fail("GetStreamUri URI mismatch")
    if text_at(media_uri, "tt:InvalidAfterConnect") != "false":
        fail("GetStreamUri InvalidAfterConnect must be false")
    if text_at(media_uri, "tt:InvalidAfterReboot") != "false":
        fail("GetStreamUri InvalidAfterReboot must be false")
    if text_at(media_uri, "tt:Timeout") != "PT0S":
        fail("GetStreamUri Timeout must be PT0S")

    unknown_profile = envelope(
        "<trt:GetStreamUri><trt:StreamSetup>"
        "<tt:Stream>RTP-Unicast</tt:Stream>"
        "<tt:Transport><tt:Protocol>UDP</tt:Protocol></tt:Transport>"
        "</trt:StreamSetup><trt:ProfileToken>missing</trt:ProfileToken>"
        "</trt:GetStreamUri>"
    )
    status, _, response_body = authorized_post(
        http_port,
        MEDIA_PATH,
        unknown_profile,
    )
    if status != 500 or "ter:NoProfile" not in response_body:
        fail("unknown profile did not return ter:NoProfile fault")

    invalid_setup = envelope(
        "<trt:GetStreamUri><trt:StreamSetup>"
        "<tt:Stream>RTP-Unicast</tt:Stream>"
        "<tt:Transport><tt:Protocol>HTTP</tt:Protocol></tt:Transport>"
        "</trt:StreamSetup>"
        f"<trt:ProfileToken>{PROFILE_TOKEN}</trt:ProfileToken>"
        "</trt:GetStreamUri>"
    )
    status, _, response_body = authorized_post(
        http_port,
        MEDIA_PATH,
        invalid_setup,
    )
    if status != 500 or "ter:InvalidStreamSetup" not in response_body:
        fail("unsupported StreamSetup did not return ter:InvalidStreamSetup")


def ws_security_header(nonce_bytes: bytes, created: str, password: str) -> str:
    nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")
    digest = hashlib.sha1(
        nonce_bytes + created.encode("utf-8") + password.encode("utf-8")
    ).digest()
    digest_b64 = base64.b64encode(digest).decode("ascii")
    return (
        "<wsse:Security><wsse:UsernameToken>"
        f"<wsse:Username>{USERNAME}</wsse:Username>"
        f'<wsse:Password Type="{WSSE_PASSWORD_DIGEST}">{digest_b64}</wsse:Password>'
        f'<wsse:Nonce EncodingType="{WSSE_BASE64}">{nonce_b64}</wsse:Nonce>'
        f"<wsu:Created>{created}</wsu:Created>"
        "</wsse:UsernameToken></wsse:Security>"
    )


def check_ws_security(http_port: int) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    created = now.strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    nonce = secrets.token_bytes(16)
    body = envelope(
        "<trt:GetProfiles/>",
        header=ws_security_header(nonce, created, PASSWORD),
    )
    status, _, response_body = soap_post(http_port, MEDIA_PATH, body)
    if status != 200:
        fail(f"WS-Security UsernameToken failed with HTTP {status}: {response_body}")
    status, _, response_body = soap_post(http_port, MEDIA_PATH, body)
    if status != 400 or "ter:NotAuthorized" not in response_body:
        fail("replayed WS-Security UsernameToken was not rejected")

    bad_body = envelope(
        "<trt:GetProfiles/>",
        header=ws_security_header(
            secrets.token_bytes(16),
            created,
            "wrong-password",
        ),
    )
    status, _, response_body = soap_post(http_port, MEDIA_PATH, bad_body)
    if status != 400 or "ter:NotAuthorized" not in response_body:
        fail("invalid WS-Security password was not rejected")

    stale_created = (now - datetime.timedelta(minutes=10)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    stale_body = envelope(
        "<trt:GetProfiles/>",
        header=ws_security_header(
            secrets.token_bytes(16),
            stale_created,
            PASSWORD,
        ),
    )
    status, _, response_body = soap_post(http_port, MEDIA_PATH, stale_body)
    if status != 400 or "ter:NotAuthorized" not in response_body:
        fail("stale WS-Security Created timestamp was not rejected")

    future_created = (now + datetime.timedelta(minutes=10)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    future_body = envelope(
        "<trt:GetProfiles/>",
        header=ws_security_header(
            secrets.token_bytes(16),
            future_created,
            PASSWORD,
        ),
    )
    status, _, response_body = soap_post(http_port, MEDIA_PATH, future_body)
    if status != 400 or "ter:NotAuthorized" not in response_body:
        fail("future WS-Security Created timestamp was not rejected")

    invalid_body = envelope(
        "<trt:GetProfiles/>",
        header=ws_security_header(
            secrets.token_bytes(16),
            "not-a-date",
            PASSWORD,
        ),
    )
    status, _, response_body = soap_post(http_port, MEDIA_PATH, invalid_body)
    if status != 400 or "ter:NotAuthorized" not in response_body:
        fail("invalid WS-Security Created timestamp was not rejected")

    offset_zone = datetime.timezone(datetime.timedelta(hours=8))
    offset_created = now.astimezone(offset_zone).strftime(
        "%Y-%m-%dT%H:%M:%S.%f+08:00"
    )
    offset_body = envelope(
        "<trt:GetProfiles/>",
        header=ws_security_header(
            secrets.token_bytes(16),
            offset_created,
            PASSWORD,
        ),
    )
    status, _, response_body = soap_post(http_port, MEDIA_PATH, offset_body)
    if status != 200:
        fail(f"offset WS-Security Created timestamp failed: {status}")


def run_checks(http_port: int, discovery_port: int, control_port: int, token: str) -> None:
    check_discovery(discovery_port, http_port)
    check_capabilities(http_port)
    check_profiles_and_stream_uri(http_port)
    check_ws_security(http_port)
    metrics = scrape_metrics(control_port, token)
    required = {
        "rivulet_onvif_enabled": 1,
        "rivulet_onvif_http_requests_total": 1,
        "rivulet_onvif_soap_requests_total": 1,
        "rivulet_onvif_discovery_probes_total": 1,
        "rivulet_onvif_discovery_matches_total": 1,
        "rivulet_onvif_auth_challenges_total": 1,
        "rivulet_onvif_auth_failures_total": 1,
        "rivulet_onvif_get_profiles_total": 1,
        "rivulet_onvif_get_stream_uri_total": 1,
        "rivulet_onvif_soap_faults_total": 1,
    }
    for metric, minimum in required.items():
        if metrics.get(metric, 0) < minimum:
            fail(f"metric {metric} expected >= {minimum}, got {metrics.get(metric)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(DEFAULT_BINARY))
    args = parser.parse_args()

    binary = pathlib.Path(args.binary)
    if not binary.is_file():
        fail(f"binary not found: {binary}; run `zig build` first")

    http_port = free_port(socket.SOCK_STREAM)
    discovery_port = free_port(socket.SOCK_DGRAM)
    control_port = free_port(socket.SOCK_STREAM)
    token = secrets.token_urlsafe(24)
    process: subprocess.Popen[str] | None = None
    with tempfile.TemporaryDirectory(
        prefix="rivulet-onvif-interop-",
    ) as temporary:
        config_path = pathlib.Path(temporary) / "config.json"
        process = start_server(
            binary,
            config_path,
            http_port,
            control_port,
            discovery_port,
            token,
        )
        try:
            wait_for_metrics(process, control_port, token)
            run_checks(http_port, discovery_port, control_port, token)
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5.0)
            if process.returncode not in (0, -signal.SIGTERM):
                output = process.stdout.read() if process.stdout else ""
                fail(f"Rivulet exited with {process.returncode}:\n{output}")
    print(
        json.dumps(
            {
                "ok": True,
                "external_network": False,
                "checks": [
                    "ws-discovery-probe",
                    "ws-discovery-qname-filter",
                    "get-capabilities",
                    "get-capabilities-categories",
                    "get-services",
                    "get-services-capabilities",
                    "get-service-capabilities",
                    "get-profiles-md5-digest",
                    "get-profiles-sha256-digest",
                    "digest-replay-rejected",
                    "ws-security-username-token",
                    "ws-security-created-window",
                    "ws-security-offset-timestamp",
                    "get-stream-uri",
                    "soap-faults",
                    "prometheus-metrics",
                ],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
