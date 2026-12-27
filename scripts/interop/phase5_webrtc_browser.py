#!/usr/bin/env python3
"""Controlled local Chrome WHIP/WHEP interoperability check.

The script launches one isolated headless Chrome process against loopback-only
local HTTP/UDP endpoints, verifies CORS, partial m-line rejection, trickle PATCH,
DTLS-SRTP media round-trip, and decodes the proxy-captured traffic with tshark.
Chrome, tshark and the generated pcap are development evidence only.
"""

from __future__ import annotations

import argparse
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
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from phase5_local_interop import RivuletProcess, fail, free_port


ROOT = pathlib.Path(__file__).resolve().parents[2]

# Test-only P-256 certificate and private scalar shared with the Zig runtime
# tests. Chrome validates the fingerprint from SDP, not a public trust chain.
TEST_CERTIFICATE_DER_HEX = (
    "3082012c3081d4020900a59883e2b2b9348b300a06082a8648ce3d040302"
    "301e311c301a06035504030c13526976756c657420576562525443205465"
    "73743020170d3236313232303036303832355a180f323035343035303730"
    "36303832355a301e311c301a06035504030c13526976756c657420576562"
    "52544320546573743059301306072a8648ce3d020106082a8648ce3d0301"
    "0703420004645a0bb74230298063cbba3b2b3585c3f5362e4678e84868b7"
    "d04ae875b02eb3c6acfb4dc89b5fb30d5fdec5eeba1143c15630c529b5f0"
    "105fcea694ce5893ec300a06082a8648ce3d040302034700304402206baa"
    "4ad5099d2b479ae7e99a487b0c5b3b39c9c82e920782d0e6563c4e0c4ae7"
    "02206e00641d2fd655eff2363a1baa327e2efa8e20aadbd8dd853366849"
    "63607cbd2"
)
TEST_PRIVATE_KEY_HEX = (
    "a2f21dcf5e7e8ac50333766999c1fd714e3df15f28dc0943e23150e5e7d60252"
)

CREATE_STREAM_BODY = json.dumps(
    {
        "tenant": "tenant",
        "namespace": "live",
        "stream_id": "browser-webrtc",
        "tracks": [
            {
                "id": "v0",
                "kind": "video",
                "codec": "h264",
                "clock_rate": 90000,
                "payload_format": "rtp_h264",
            }
        ],
    }
)

PAGE_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Rivulet local WebRTC check</title></head>
<body>
<pre id="result">running</pre>
<video id="remoteVideo" autoplay muted playsinline width="320" height="180"></video>
<script>
const cfg = __CONFIG_JSON__;
const result = {ok: false, verified: false};
const apiBase = cfg.api_base;
const streamId = cfg.stream_id;
const authorization = `Bearer ${cfg.token}`;
let whipLocation = null;
let whepLocation = null;
let publisher = null;
let player = null;
let canvasTimer = null;
let audioContext = null;
let localStream = null;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(label, predicate, timeoutMs) {
  const deadline = performance.now() + (timeoutMs || 12000);
  let lastError = null;
  while (performance.now() < deadline) {
    try {
      const value = await predicate();
      if (value) return value;
    } catch (err) {
      lastError = err;
    }
    await sleep(100);
  }
  throw new Error(`timeout waiting for ${label}${lastError ? `: ${lastError}` : ""}`);
}

function findMid(sdp, kind) {
  const lines = sdp.split(/\\r\\n/);
  let inSection = false;
  for (const line of lines) {
    if (line.startsWith("m=")) {
      inSection = line.startsWith(`m=${kind} `);
      continue;
    }
    if (inSection && line.startsWith("a=mid:")) return line.slice("a=mid:".length);
  }
  return null;
}

function findMediaPayloadType(sdp, kind) {
  const prefix = `m=${kind} `;
  const line = sdp.split(/\\r\\n/).find((value) => value.startsWith(prefix));
  if (!line) return null;
  const fields = line.split(" ");
  if (fields.length < 4) return null;
  const payloadType = Number.parseInt(fields[3], 10);
  return Number.isNaN(payloadType) ? null : payloadType;
}

function findExtmapId(sdp, uri) {
  for (const line of sdp.split(/\\r\\n/)) {
    if (!line.startsWith("a=extmap:")) continue;
    const rest = line.slice("a=extmap:".length);
    const space = rest.indexOf(" ");
    if (space < 0) continue;
    if (rest.slice(space + 1).trim() !== uri) continue;
    const id = Number.parseInt(rest.slice(0, space).split("/")[0], 10);
    if (!Number.isNaN(id)) return id;
  }
  return null;
}

async function patchTrickle(offerSdp, location, etag) {
  const lines = offerSdp.split(/\\r\\n/);
  const index = lines.findIndex((line) => line.startsWith("m=video "));
  if (index < 0) throw new Error("offer has no video m-line");
  const mediaLine = lines[index];
  const mid = findMid(offerSdp, "video");
  if (!mid) throw new Error("offer video m-line has no mid");
  const fragment =
    `a=group:BUNDLE ${mid}\\r\\n` +
    `${mediaLine}\\r\\n` +
    `a=mid:${mid}\\r\\n` +
    "a=candidate:1 1 udp 2122260223 192.0.2.10 50000 typ host generation 0\\r\\n" +
    "a=end-of-candidates\\r\\n";
  const response = await fetch(location, {
    method: "PATCH",
    mode: "cors",
    headers: {
      "Authorization": authorization,
      "Content-Type": "application/trickle-ice-sdpfrag",
      "If-Match": etag,
    },
    body: fragment,
  });
  const responseEtag = response.headers.get("ETag");
  if (response.status !== 204) {
    throw new Error(`trickle PATCH failed: ${response.status} ${await response.text()}`);
  }
  if (responseEtag !== null) throw new Error("trickle PATCH unexpectedly returned ETag");
  return true;
}

async function deleteResource(url) {
  const response = await fetch(url, {
    method: "DELETE",
    mode: "cors",
    headers: {"Authorization": authorization},
  });
  return response.status;
}

async function outboundVideoStats(pc) {
  const stats = await pc.getStats();
  const summary = {packets: 0, bytes: 0, frames: 0};
  stats.forEach((report) => {
    if (report.type === "outbound-rtp" && report.kind === "video") {
      summary.packets += report.packetsSent || 0;
      summary.bytes += report.bytesSent || 0;
      summary.frames += report.framesEncoded || 0;
    }
  });
  return summary;
}

async function inboundVideoStats(pc) {
  const stats = await pc.getStats();
  const summary = {packets: 0, bytes: 0, frames: 0};
  stats.forEach((report) => {
    if (report.type === "inbound-rtp" && report.kind === "video") {
      summary.packets += report.packetsReceived || 0;
      summary.bytes += report.bytesReceived || 0;
      summary.frames += report.framesDecoded || 0;
    }
  });
  return summary;
}

async function verify() {
  const videoCaps = RTCRtpSender.getCapabilities("video");
  const hasH264 = !!videoCaps &&
    videoCaps.codecs.some((codec) => codec.mimeType.toLowerCase() === "video/h264");
  result.h264Exposed = hasH264;
  if (!hasH264) throw new Error("Chrome did not expose H264 WebRTC codec");

  const canvas = document.createElement("canvas");
  canvas.width = 320;
  canvas.height = 180;
  document.body.appendChild(canvas);
  const context = canvas.getContext("2d");
  let frameIndex = 0;
  const draw = () => {
    context.fillStyle = `hsl(${(frameIndex * 7) % 360} 80% 50%)`;
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = "#ffffff";
    context.fillRect((frameIndex * 5) % 290, 60, 30, 30);
    frameIndex += 1;
  };
  draw();
  canvasTimer = setInterval(draw, 66);
  localStream = canvas.captureStream(15);
  const videoTrack = localStream.getVideoTracks()[0];
  if (!videoTrack) throw new Error("canvas captureStream produced no video track");
  try {
    audioContext = new AudioContext();
    if (audioContext.state === "suspended") audioContext.resume().catch(() => {});
    const oscillator = audioContext.createOscillator();
    const destination = audioContext.createMediaStreamDestination();
    oscillator.connect(destination);
    oscillator.start();
    const audioTrack = destination.stream.getAudioTracks()[0];
    if (audioTrack) localStream.addTrack(audioTrack);
  } catch (err) {
    result.audioContextError = String(err);
  }

  publisher = new RTCPeerConnection({
    iceServers: [],
    bundlePolicy: "max-bundle",
    rtcpMuxPolicy: "require",
  });
  publisher.oniceconnectionstatechange = () => {
    result.whipIceState = publisher.iceConnectionState;
  };
  publisher.onconnectionstatechange = () => {
    result.whipConnectionState = publisher.connectionState;
  };
  publisher.onicegatheringstatechange = () => {
    result.whipIceGatheringState = publisher.iceGatheringState;
  };
  publisher.addTransceiver(videoTrack, {direction: "sendonly", streams: [localStream]});
  const audioTrack = localStream.getAudioTracks()[0];
  if (audioTrack) {
    publisher.addTransceiver(audioTrack, {direction: "sendonly", streams: [localStream]});
  } else {
    publisher.addTransceiver("audio", {direction: "sendonly"});
  }
  const offer = await publisher.createOffer();
  await publisher.setLocalDescription(offer);
  const whipOfferSdp = publisher.localDescription.sdp;
  if (!whipOfferSdp.includes("\\r\\nm=audio ")) {
    throw new Error("WHIP offer did not contain the partial-rejection audio m-line");
  }

  const whipResponse = await fetch(`${apiBase}/v0/whip/${streamId}`, {
    method: "POST",
    mode: "cors",
    headers: {
      "Authorization": authorization,
      "Content-Type": "application/sdp",
    },
    body: whipOfferSdp,
  });
  result.whipPostStatus = whipResponse.status;
  const whipAnswer = await whipResponse.text();
  if (whipResponse.status !== 201) {
    throw new Error(`WHIP POST failed: ${whipResponse.status} ${whipAnswer}`);
  }
  const whipLocationHeader = whipResponse.headers.get("Location");
  const whipEtag = whipResponse.headers.get("ETag");
  result.locationExposed = !!whipLocationHeader;
  result.etagExposed = !!whipEtag;
  if (!whipLocationHeader || !whipEtag) {
    throw new Error("browser could not read Location/ETag through CORS");
  }
  whipLocation = new URL(whipLocationHeader, apiBase).toString();
  result.whipLocation = whipLocation;

  const answerLines = whipAnswer.split(/\\r\\n/);
  const audioAnswer = answerLines.find((line) => line.startsWith("m=audio "));
  const videoAnswer = answerLines.find((line) => line.startsWith("m=video "));
  const offerAudioMid = findMid(whipOfferSdp, "audio");
  const offerVideoMid = findMid(whipOfferSdp, "video");
  const bundleLine = answerLines.find((line) => line.startsWith("a=group:BUNDLE ")) || "";
  const bundleMids = bundleLine.split(/\\s+/).slice(1);
  result.partialAudioRejected = !!audioAnswer && audioAnswer.startsWith("m=audio 0 ");
  result.partialVideoAccepted = !!videoAnswer && videoAnswer.startsWith("m=video 9 ");
  result.bundleExcludesRejectedAudio = !!offerAudioMid && !bundleMids.includes(offerAudioMid);
  result.bundleIncludesAcceptedVideo = !!offerVideoMid && bundleMids.includes(offerVideoMid);
  if (!result.partialAudioRejected || !result.partialVideoAccepted ||
      !result.bundleExcludesRejectedAudio || !result.bundleIncludesAcceptedVideo) {
    throw new Error("partial m-line rejection did not match the offered sections");
  }
  await publisher.setRemoteDescription({type: "answer", sdp: whipAnswer});
  await patchTrickle(whipOfferSdp, whipLocation, whipEtag);
  result.whipTrickleStatus = 204;
  result.corsPreflightPassed = true;
  await waitFor(
    "WHIP connection",
    () => publisher.connectionState === "connected" &&
      (publisher.iceConnectionState === "connected" ||
       publisher.iceConnectionState === "completed"),
    15000,
  );
  result.whipConnectionState = publisher.connectionState;
  result.whipIceState = publisher.iceConnectionState;
  await waitFor(
    "WHIP outbound video",
    async () => (await outboundVideoStats(publisher)).packets > 0,
    15000,
  );

  player = new RTCPeerConnection({
    iceServers: [],
    bundlePolicy: "max-bundle",
    rtcpMuxPolicy: "require",
  });
  player.oniceconnectionstatechange = () => {
    result.whepIceState = player.iceConnectionState;
  };
  player.onconnectionstatechange = () => {
    result.whepConnectionState = player.connectionState;
  };
  const remoteStream = new MediaStream();
  let receivedTrack = false;
  player.ontrack = (event) => {
    if (event.track.kind !== "video") return;
    receivedTrack = true;
    remoteStream.addTrack(event.track);
    const element = document.getElementById("remoteVideo");
    element.srcObject = remoteStream;
    const playPromise = element.play();
    if (playPromise) playPromise.catch(() => {});
  };
  player.addTransceiver("video", {direction: "recvonly"});
  const whepOffer = await player.createOffer();
  await player.setLocalDescription(whepOffer);
  const whepOfferSdp = player.localDescription.sdp;
  result.whepMid = findMid(whepOfferSdp, "video");
  result.whepMidExtensionId = findExtmapId(
    whepOfferSdp,
    "urn:ietf:params:rtp-hdrext:sdes:mid",
  );
  const whepResponse = await fetch(`${apiBase}/v0/whep/${streamId}`, {
    method: "POST",
    mode: "cors",
    headers: {
      "Authorization": authorization,
      "Content-Type": "application/sdp",
    },
    body: whepOfferSdp,
  });
  result.whepPostStatus = whepResponse.status;
  const whepAnswer = await whepResponse.text();
  if (whepResponse.status !== 201) {
    throw new Error(`WHEP POST failed: ${whepResponse.status} ${whepAnswer}`);
  }
  const whepLocationHeader = whepResponse.headers.get("Location");
  const whepEtag = whepResponse.headers.get("ETag");
  if (!whepLocationHeader || !whepEtag) {
    throw new Error("browser could not read WHEP Location/ETag through CORS");
  }
  whepLocation = new URL(whepLocationHeader, apiBase).toString();
  result.whepLocation = whepLocation;
  result.whepPayloadType = findMediaPayloadType(whepAnswer, "video");
  await player.setRemoteDescription({type: "answer", sdp: whepAnswer});
  await patchTrickle(whepOfferSdp, whepLocation, whepEtag);
  result.whepTrickleStatus = 204;
  await waitFor(
    "WHEP connection",
    () => player.connectionState === "connected" &&
      (player.iceConnectionState === "connected" ||
       player.iceConnectionState === "completed"),
    15000,
  );
  await waitFor("WHEP video track", () => receivedTrack, 10000);
  await waitFor(
    "WHEP decoded video",
    async () => {
      const stats = await inboundVideoStats(player);
      const element = document.getElementById("remoteVideo");
      return stats.bytes > 0 && stats.frames > 0 &&
        element.readyState >= 2 && element.videoWidth > 0;
    },
    20000,
  );
  result.whepConnectionState = player.connectionState;
  result.whepIceState = player.iceConnectionState;
  result.whipOutbound = await outboundVideoStats(publisher);
  result.whepInbound = await inboundVideoStats(player);
  await sleep(1200);
  result.verified = true;
}

async function report(stage) {
  try {
    const response = await fetch(stage, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(result),
    });
    if (!response.ok) throw new Error(`local report failed: ${response.status}`);
  } catch (err) {
    result.reportError = String(err);
  }
}

async function cleanup() {
  if (whipLocation && result.whipDeleteStatus === undefined) {
    try {
      result.whipDeleteStatus = await deleteResource(whipLocation);
    } catch (err) {
      result.whipDeleteError = String(err);
    }
  }
  if (whepLocation && result.whepDeleteStatus === undefined) {
    try {
      result.whepDeleteStatus = await deleteResource(whepLocation);
    } catch (err) {
      result.whepDeleteError = String(err);
    }
  }
  if (publisher) publisher.close();
  if (player) player.close();
  if (localStream) {
    for (const track of localStream.getTracks()) track.stop();
  }
  if (canvasTimer !== null) clearInterval(canvasTimer);
  if (audioContext) {
    try {
      await audioContext.close();
    } catch (err) {
      result.audioCloseError = String(err);
    }
  }
}

(async () => {
  try {
    await verify();
  } catch (err) {
    result.error = String(err && err.stack ? err.stack : err);
    if (publisher) {
      result.whipConnectionState = publisher.connectionState;
      result.whipIceState = publisher.iceConnectionState;
      result.whipIceGatheringState = publisher.iceGatheringState;
      try {
        result.whipOutbound = await outboundVideoStats(publisher);
      } catch (_) {}
    }
    if (player) {
      result.whepConnectionState = player.connectionState;
      result.whepIceState = player.iceConnectionState;
      try {
        result.whepInbound = await inboundVideoStats(player);
      } catch (_) {}
    }
  }
  await report("/precheck");
  await cleanup();
  result.ok = result.verified === true &&
    result.whipDeleteStatus === 200 &&
    result.whepDeleteStatus === 200 &&
    !result.error;
  document.getElementById("result").textContent = JSON.stringify(result);
  await report("/result");
  try {
    await fetch("/done", {method: "POST"});
  } catch (_) {}
})();
</script>
<img id="hold" src="/hold" width="1" height="1" alt="">
</body>
</html>
"""


def find_chrome(override: str | None) -> pathlib.Path:
    candidates = []
    if override:
        candidates.append(override)
    if "RIVULET_CHROME" in os.environ:
        candidates.append(os.environ["RIVULET_CHROME"])
    candidates.extend(
        [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            shutil.which("google-chrome"),
            shutil.which("chromium"),
            shutil.which("chromium-browser"),
        ]
    )
    for candidate in candidates:
        if candidate and pathlib.Path(candidate).is_file():
            return pathlib.Path(candidate)
    fail("Chrome/Chromium executable was not found")
    raise AssertionError


def api_request(
    port: int,
    token: str,
    method: str,
    path: str,
    body: str | None = None,
    content_type: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    headers = {"Authorization": f"Bearer {token}"}
    if content_type:
        headers["Content-Type"] = content_type
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        return response.status, dict(response.getheaders()), payload
    finally:
        connection.close()


def parse_metrics(text: str) -> dict[str, float]:
    values: dict[str, float] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            values[parts[0]] = float(parts[1])
        except ValueError:
            continue
    return values


class BrowserPageState:
    def __init__(self, config: dict, control_port: int, token: str) -> None:
        self.config = config
        self.control_port = control_port
        self.token = token
        self.page_html = PAGE_HTML.replace("__CONFIG_JSON__", json.dumps(config))
        self.result: dict | None = None
        self.metrics: dict[str, float] | None = None
        self.done = threading.Event()
        self.lock = threading.Lock()

    def capture_metrics(self) -> None:
        status, _, body = api_request(
            self.control_port,
            self.token,
            "GET",
            "/v0/metrics",
        )
        if status == 200:
            with self.lock:
                self.metrics = parse_metrics(body.decode("utf-8", "replace"))


class BrowserPageHandler(BaseHTTPRequestHandler):
    server_version = "RivuletInteropPage/1.0"

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def _state(self) -> BrowserPageState:
        return self.server.state  # type: ignore[attr-defined]

    def _reply(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        state = self._state()
        if self.path == "/":
            self._reply(200, "text/html; charset=utf-8", state.page_html.encode())
            return
        if self.path == "/hold":
            state.done.wait(timeout=25.0)
            self._reply(
                200,
                "image/gif",
                b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00"
                b"\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,"
                b"\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;",
            )
            return
        self._reply(404, "text/plain", b"not found")

    def do_POST(self) -> None:
        state = self._state()
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        if self.path == "/precheck":
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = {"ok": False, "error": "invalid precheck JSON"}
            with state.lock:
                state.result = parsed
            state.capture_metrics()
            self._reply(200, "application/json", b'{"ok":true}')
            return
        if self.path == "/result":
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                parsed = {"ok": False, "error": "invalid final result JSON"}
            with state.lock:
                state.result = parsed
            self._reply(200, "application/json", b'{"ok":true}')
            return
        if self.path == "/done":
            state.done.set()
            self._reply(204, "application/json", b"")
            return
        self._reply(404, "text/plain", b"not found")


def ip_checksum(header: bytes) -> int:
    if len(header) % 2 != 0:
        header += b"\x00"
    total = 0
    for index in range(0, len(header), 2):
        total += (header[index] << 8) | header[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def raw_udp_frame(
    source_port: int,
    destination_port: int,
    payload: bytes,
    identification: int,
) -> bytes:
    udp_length = 8 + len(payload)
    total_length = 20 + udp_length
    source_ip = socket.inet_aton("127.0.0.1")
    destination_ip = source_ip
    ip_header_without_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification & 0xFFFF,
        0x4000,
        64,
        17,
        0,
        source_ip,
        destination_ip,
    )
    checksum = ip_checksum(ip_header_without_checksum)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        identification & 0xFFFF,
        0x4000,
        64,
        17,
        checksum,
        source_ip,
        destination_ip,
    )
    udp_header = struct.pack(
        "!HHHH",
        source_port,
        destination_port,
        udp_length,
        0,
    )
    return ip_header + udp_header + payload


class UdpCaptureProxy:
    """User-space per-client loopback proxy with an offline pcap capture."""

    def __init__(self, server_port: int) -> None:
        self.server_port = server_port
        self.server_address = ("127.0.0.1", server_port)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.upstreams: dict[tuple[str, int], tuple[socket.socket, int]] = {}
        self.packets: list[tuple[float, int, int, bytes]] = []
        self.threads: list[threading.Thread] = []
        self.packet_id = 1
        self.listener_thread: threading.Thread | None = None

    def start(self) -> None:
        self.listener_thread = threading.Thread(
            target=self._listen_loop,
            daemon=True,
        )
        self.listener_thread.start()

    def _capture(self, source_port: int, destination_port: int, payload: bytes) -> None:
        with self.lock:
            self.packets.append(
                (time.time(), source_port, destination_port, payload)
            )

    def _listen_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                payload, client_address = self.listener.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                upstream = self.upstreams.get(client_address)
                if upstream is None:
                    socket_obj = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    socket_obj.bind(("127.0.0.1", 0))
                    socket_obj.settimeout(0.1)
                    upstream_port = socket_obj.getsockname()[1]
                    self.upstreams[client_address] = (socket_obj, upstream_port)
                    upstream = (socket_obj, upstream_port)
                    thread = threading.Thread(
                        target=self._upstream_loop,
                        args=(socket_obj, client_address, upstream_port),
                        daemon=True,
                    )
                    self.threads.append(thread)
                    thread.start()
            socket_obj, upstream_port = upstream
            self._capture(upstream_port, self.server_port, payload)
            try:
                socket_obj.sendto(payload, self.server_address)
            except OSError:
                continue

    def _upstream_loop(
        self,
        socket_obj: socket.socket,
        client_address: tuple[str, int],
        upstream_port: int,
    ) -> None:
        while not self.stop_event.is_set():
            try:
                payload, source = socket_obj.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if source != self.server_address:
                continue
            self._capture(self.server_port, upstream_port, payload)
            try:
                self.listener.sendto(payload, client_address)
            except OSError:
                return

    def stop(self) -> None:
        self.stop_event.set()
        try:
            self.listener.close()
        except OSError:
            pass
        with self.lock:
            upstreams = list(self.upstreams.values())
        for socket_obj, _ in upstreams:
            try:
                socket_obj.close()
            except OSError:
                pass
        if self.listener_thread is not None:
            self.listener_thread.join(timeout=1.0)
        for thread in self.threads:
            thread.join(timeout=1.0)

    def write_pcap(self, path: pathlib.Path) -> None:
        with self.lock:
            packets = sorted(self.packets)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as output:
            output.write(
                struct.pack(
                    "<IHHiIII",
                    0xA1B2C3D4,
                    2,
                    4,
                    0,
                    0,
                    65535,
                    101,
                )
            )
            for timestamp, source_port, destination_port, payload in packets:
                if len(payload) > 65507:
                    continue
                frame = raw_udp_frame(
                    source_port,
                    destination_port,
                    payload,
                    self.packet_id,
                )
                self.packet_id += 1
                seconds = int(timestamp)
                microseconds = int((timestamp - seconds) * 1_000_000)
                output.write(
                    struct.pack(
                        "<IIII",
                        seconds,
                        microseconds,
                        len(frame),
                        len(frame),
                    )
                )
                output.write(frame)


def tshark_count(tshark: str, pcap_path: pathlib.Path, display_filter: str) -> int:
    proc = subprocess.run(
        [
            tshark,
            "-r",
            str(pcap_path),
            "-Y",
            display_filter,
            "-T",
            "fields",
            "-e",
            "frame.number",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
    )
    if proc.returncode != 0:
        fail(f"tshark filter {display_filter!r} failed: {proc.stderr.strip()}")
    return len([line for line in proc.stdout.splitlines() if line.strip()])


def one_byte_extension(payload: bytes, extension_id: int) -> bytes | None:
    if len(payload) < 12 or (payload[0] >> 6) != 2:
        return None
    if (payload[0] & 0x10) == 0:
        return None
    cursor = 12 + (payload[0] & 0x0F) * 4
    if cursor + 4 > len(payload):
        return None
    profile, words = struct.unpack_from("!HH", payload, cursor)
    cursor += 4
    end = cursor + words * 4
    if profile != 0xBEDE or end > len(payload):
        return None
    while cursor < end:
        header = payload[cursor]
        if header == 0:
            cursor += 1
            continue
        element_id = header >> 4
        length = (header & 0x0F) + 1
        cursor += 1
        if element_id == 15 or element_id == 0 or cursor + length > end:
            break
        if element_id == extension_id:
            return payload[cursor : cursor + length]
        cursor += length
    return None


def inspect_pcap_media(
    pcap_path: pathlib.Path,
    server_port: int,
    payload_type: int | None,
    mid_extension_id: int | None,
    expected_mid: str | None,
) -> dict[str, int]:
    data = pcap_path.read_bytes()
    if len(data) < 24 or data[:4] != b"\xd4\xc3\xb2\xa1":
        fail("unexpected pcap header; expected little-endian microsecond pcap")
    counts = {
        "rtp_client_to_server": 0,
        "rtp_server_to_client": 0,
        "rtp_server_with_extension": 0,
        "rtp_server_with_expected_mid": 0,
        "srtcp_client_to_server": 0,
        "srtcp_server_to_client": 0,
        "srtcp_encrypted": 0,
    }
    offset = 24
    expected_mid_bytes = expected_mid.encode() if expected_mid else None
    while offset + 16 <= len(data):
        _, _, captured, _ = struct.unpack_from("<IIII", data, offset)
        offset += 16
        if offset + captured > len(data):
            fail("truncated pcap packet record")
        frame = data[offset : offset + captured]
        offset += captured
        if len(frame) < 28 or (frame[0] >> 4) != 4 or frame[9] != 17:
            continue
        header_length = (frame[0] & 0x0F) * 4
        if header_length < 20 or header_length + 8 > len(frame):
            continue
        _, _, udp_length, _ = struct.unpack_from(
            "!HHHH",
            frame,
            header_length,
        )
        if udp_length < 8 or header_length + udp_length > len(frame):
            continue
        source_port, destination_port = struct.unpack_from(
            "!HH",
            frame,
            header_length,
        )
        payload = frame[header_length + 8 : header_length + udp_length]
        if len(payload) < 12 or (payload[0] >> 6) != 2:
            continue
        raw_type = payload[1]
        is_rtp = (
            (raw_type & 0x7F) == payload_type
            if payload_type is not None
            else raw_type < 192
        )
        if is_rtp:
            if len(payload) < 12 + 16:
                continue
            if source_port == server_port:
                counts["rtp_server_to_client"] += 1
                if (payload[0] & 0x10) != 0:
                    counts["rtp_server_with_extension"] += 1
                if mid_extension_id is not None and expected_mid_bytes is not None:
                    mid = one_byte_extension(payload, mid_extension_id)
                    if mid == expected_mid_bytes:
                        counts["rtp_server_with_expected_mid"] += 1
            elif destination_port == server_port:
                counts["rtp_client_to_server"] += 1
            continue
        if 200 <= raw_type <= 204 and len(payload) >= 28:
            if source_port == server_port:
                counts["srtcp_server_to_client"] += 1
            elif destination_port == server_port:
                counts["srtcp_client_to_server"] += 1
            trailer = struct.unpack_from("!I", payload, len(payload) - 4)[0]
            if trailer & 0x8000_0000:
                counts["srtcp_encrypted"] += 1
    return counts


def decode_pcap(
    tshark: str,
    pcap_path: pathlib.Path,
    server_port: int,
    result: dict,
) -> dict[str, int]:
    counts = {
        "stun": tshark_count(tshark, pcap_path, "stun"),
        "dtls": tshark_count(tshark, pcap_path, "dtls"),
        "dtls_handshake": tshark_count(tshark, pcap_path, "dtls.handshake"),
        "dtls_use_srtp": tshark_count(
            tshark,
            pcap_path,
            "dtls.use_srtp.protection_profile",
        ),
        "srtcp": tshark_count(tshark, pcap_path, "srtcp"),
    }
    if counts["stun"] < 2:
        fail("offline pcap did not decode STUN Binding traffic")
    if counts["dtls_handshake"] < 2:
        fail("offline pcap did not decode the DTLS handshake")
    if counts["dtls_use_srtp"] < 1:
        fail("offline pcap did not decode DTLS-SRTP profile negotiation")
    if counts["srtcp"] < 1:
        fail("offline pcap did not decode SRTCP control traffic")
    counts.update(
        inspect_pcap_media(
            pcap_path,
            server_port,
            result.get("whepPayloadType"),
            result.get("whepMidExtensionId"),
            result.get("whepMid"),
        )
    )
    if counts["rtp_client_to_server"] < 1:
        fail("offline pcap did not contain client-to-server SRTP media")
    if counts["rtp_server_to_client"] < 1:
        fail("offline pcap did not contain server-to-client SRTP media")
    if counts["rtp_server_with_extension"] < 1:
        fail("server-to-client RTP did not carry negotiated header extensions")
    if (
        result.get("whepMidExtensionId") is not None
        and result.get("whepMid")
        and counts["rtp_server_with_expected_mid"] < 1
    ):
        fail("server-to-client RTP did not carry the expected BUNDLE MID")
    if counts["srtcp_encrypted"] < 1:
        fail("offline pcap did not contain encrypted SRTCP traffic")
    return counts


def build_rivulet_config(
    control_port: int,
    token: str,
    webrtc_server_port: int,
    proxy_port: int,
) -> dict:
    return {
        "schema_version": 1,
        "server": {"id": "rivulet-phase5-browser", "data_dir": "."},
        "control": {
            "enabled": True,
            "listen": f"127.0.0.1:{control_port}",
            "auth_token": token,
        },
        "audit": {"enabled": False},
        "srt": {"enabled": False},
        "webrtc": {
            "enabled": True,
            "listen": f"127.0.0.1:{webrtc_server_port}",
            "candidate_address": "127.0.0.1",
            "candidate_port": proxy_port,
            "maximum_sessions": 8,
            "data_channel_enabled": False,
            "receive_batch_max": 16,
            "peer_timeout_ms": 30000,
            "track_id": 1,
            "payload_type": 96,
            "track_kind": "video",
            "codec": "h264",
            "payload_format": "rtp_h264",
            "clock_rate": 90000,
            "certificate_der_hex": TEST_CERTIFICATE_DER_HEX,
            "private_key_hex": TEST_PRIVATE_KEY_HEX,
        },
        "turn": {"enabled": False},
        "turn_server": {"enabled": False},
    }


def run_browser_check(
    binary: pathlib.Path,
    chrome: pathlib.Path,
    tshark: str,
    pcap_out: pathlib.Path | None,
) -> dict:
    if pcap_out is None:
        pcap_out = (
            ROOT
            / "zig-out"
            / "interop"
            / "phase5-webrtc-browser.pcap"
        )
    pcap_path = pcap_out
    rivulet_log_path = pcap_path.with_suffix(".rivulet.log")
    chrome_stderr_path = pcap_path.with_suffix(".chrome.stderr.log")
    chrome_dom_path = pcap_path.with_suffix(".chrome.dom.html")
    token = secrets.token_hex(16)
    control_port = free_port(socket.SOCK_STREAM)
    webrtc_server_port = free_port(socket.SOCK_DGRAM)
    proxy = UdpCaptureProxy(webrtc_server_port)
    config = build_rivulet_config(
        control_port,
        token,
        webrtc_server_port,
        proxy.port,
    )
    with tempfile.TemporaryDirectory(prefix="rivulet-browser-") as temp_name:
        temp = pathlib.Path(temp_name)
        profile_dir = temp / "chrome-profile"
        chrome_out = temp / "chrome.stdout"
        chrome_err = temp / "chrome.stderr"
        runtime_dir = temp / "rivulet"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        setup_failure: str | None = None
        chrome_failure: str | None = None
        result: dict | None = None
        metrics: dict[str, float] = {}
        with RivuletProcess(
            binary,
            config,
            runtime_dir,
            control_port,
            token,
        ) as runtime:
            status, _, body = api_request(
                control_port,
                token,
                "POST",
                "/v0/streams",
                CREATE_STREAM_BODY,
                "application/json",
            )
            if status != 201:
                setup_failure = (
                    "failed to create browser interop stream: "
                    f"{status} {body.decode('utf-8', 'replace')}"
                )
            else:
                stream_id = json.loads(body)["id"]
                proxy.start()
                page_state = BrowserPageState(
                    {
                        "api_base": f"http://127.0.0.1:{control_port}",
                        "stream_id": stream_id,
                        "token": token,
                    },
                    control_port,
                    token,
                )
                page_server = ThreadingHTTPServer(
                    ("127.0.0.1", 0),
                    BrowserPageHandler,
                )
                page_server.state = page_state  # type: ignore[attr-defined]
                page_port = page_server.server_address[1]
                page_thread = threading.Thread(
                    target=page_server.serve_forever,
                    kwargs={"poll_interval": 0.1},
                    daemon=True,
                )
                page_thread.start()
                chrome_command = [
                    str(chrome),
                    "--headless=new",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-default-apps",
                    "--disable-extensions",
                    "--disable-sync",
                    "--disable-features=Translate,MediaRouter,OptimizationHints",
                    "--disable-breakpad",
                    "--mute-audio",
                    "--autoplay-policy=no-user-gesture-required",
                    f"--user-data-dir={profile_dir}",
                    "--window-size=640,480",
                    "--dump-dom",
                    f"http://127.0.0.1:{page_port}/",
                ]
                chrome_process = None
                try:
                    with chrome_out.open("wb") as out_handle, chrome_err.open(
                        "wb"
                    ) as err_handle:
                        chrome_process = subprocess.Popen(
                            chrome_command,
                            stdin=subprocess.DEVNULL,
                            stdout=out_handle,
                            stderr=err_handle,
                        )
                        try:
                            chrome_process.wait(timeout=45.0)
                        except subprocess.TimeoutExpired:
                            chrome_process.terminate()
                            try:
                                chrome_process.wait(timeout=5.0)
                            except subprocess.TimeoutExpired:
                                chrome_process.kill()
                                chrome_process.wait(timeout=5.0)
                            chrome_failure = "Chrome browser interop timed out"
                    if chrome_failure is None and chrome_process.returncode != 0:
                        stderr = chrome_err.read_text(
                            encoding="utf-8",
                            errors="replace",
                        )
                        chrome_failure = (
                            f"Chrome exited with {chrome_process.returncode}: "
                            f"{stderr[-4000:]} result={page_state.result}"
                        )
                finally:
                    page_state.done.set()
                    page_server.shutdown()
                    page_server.server_close()
                    page_thread.join(timeout=2.0)
                    proxy.stop()
                proxy.write_pcap(pcap_path)
                result = page_state.result
                metrics = page_state.metrics or {}
                if not metrics:
                    page_state.capture_metrics()
                    metrics = page_state.metrics or {}

        rivulet_log = runtime.log_path.read_text(
            encoding="utf-8",
            errors="replace",
        )
        chrome_stderr = (
            chrome_err.read_text(encoding="utf-8", errors="replace")
            if chrome_err.is_file()
            else ""
        )
        chrome_dom = (
            chrome_out.read_text(encoding="utf-8", errors="replace")
            if chrome_out.is_file()
            else ""
        )
        for path, content in (
            (rivulet_log_path, rivulet_log),
            (chrome_stderr_path, chrome_stderr),
            (chrome_dom_path, chrome_dom),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        artifact_note = (
            f"pcap={pcap_path}, rivulet_log={rivulet_log_path}, "
            f"chrome_stderr={chrome_stderr_path}"
        )
        if setup_failure is not None:
            fail(f"{setup_failure}\n--- artifacts ---\n{artifact_note}")
        if chrome_failure is not None:
            fail(f"{chrome_failure}\n--- artifacts ---\n{artifact_note}")
        if result is None:
            fail(
                "browser did not report a result\n"
                f"--- artifacts ---\n{artifact_note}\n"
                f"--- DOM tail ---\n{chrome_dom[-4000:]}\n"
                f"--- Chrome stderr ---\n{chrome_stderr[-4000:]}\n"
                f"--- Rivulet log ---\n{rivulet_log[-8000:]}"
            )
        if not result.get("ok"):
            fail(
                "browser WebRTC check failed: "
                + json.dumps(result)
                + f"\n--- artifacts ---\n{artifact_note}"
                + f"\n--- metrics ---\n{json.dumps(metrics)}"
                + f"\n--- Rivulet log ---\n{rivulet_log[-8000:]}"
            )
        required_metrics = {
            "rivulet_webrtc_sessions": 2,
            "rivulet_webrtc_pending_sessions": 0,
        }
        for name, minimum in required_metrics.items():
            if metrics.get(name, -1) < minimum:
                fail(
                    f"unexpected WebRTC metric {name}: "
                    f"{metrics.get(name)} < {minimum}\n"
                    f"--- artifacts ---\n{artifact_note}"
                )
        for name in (
            "rivulet_webrtc_datagrams_received_total",
            "rivulet_webrtc_datagrams_sent_total",
        ):
            if metrics.get(name, 0) <= 0:
                fail(f"WebRTC metric {name} was not incremented")
        if not pcap_path.is_file() or pcap_path.stat().st_size <= 24:
            fail("proxy did not capture any WebRTC UDP datagrams")
        tshark_counts = decode_pcap(
            tshark,
            pcap_path,
            webrtc_server_port,
            result,
        )
        return {
            "result": result,
            "metrics": {
                name: metrics.get(name, 0)
                for name in (
                    "rivulet_webrtc_sessions",
                    "rivulet_webrtc_pending_sessions",
                    "rivulet_webrtc_datagrams_received_total",
                    "rivulet_webrtc_datagrams_sent_total",
                )
            },
            "tshark": tshark_counts,
            "pcap": str(pcap_path),
            "logs": {
                "rivulet": str(rivulet_log_path),
                "chrome_stderr": str(chrome_stderr_path),
            },
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--binary",
        default=str(ROOT / "zig-out" / "bin" / "rivulet"),
    )
    parser.add_argument("--chrome", default=None)
    parser.add_argument("--tshark", default=shutil.which("tshark"))
    parser.add_argument("--pcap-out", default=None)
    args = parser.parse_args()
    binary = pathlib.Path(args.binary)
    if not binary.is_file():
        fail(f"Rivulet binary not found: {binary}")
    if not args.tshark:
        fail("tshark is required to decode the offline browser pcap")
    chrome = find_chrome(args.chrome)
    pcap_out = pathlib.Path(args.pcap_out) if args.pcap_out else None
    outcome = run_browser_check(binary, chrome, args.tshark, pcap_out)
    result = outcome["result"]
    print(
        "PASS Chrome WHIP/WHEP: local CORS, partial m-line rejection, "
        "ETag/If-Match trickle PATCH, DTLS-SRTP and H264 video round-trip"
    )
    print(
        "INFO Chrome media: whip_out_rx="
        f"{result.get('whipOutbound', {}).get('frames', 0)} "
        "whep_frames_decoded="
        f"{result.get('whepInbound', {}).get('frames', 0)} "
        "whep_bytes_received="
        f"{result.get('whepInbound', {}).get('bytes', 0)}"
    )
    print(
        "INFO WebRTC metrics: "
        + ", ".join(
            f"{name}={value:.0f}"
            for name, value in outcome["metrics"].items()
        )
    )
    print(
        "INFO tshark offline decode: "
        + ", ".join(
            f"{name}={value}"
            for name, value in outcome["tshark"].items()
        )
    )
    print(f"INFO pcap: {outcome['pcap']}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL {exc}", file=sys.stderr)
        sys.exit(1)
