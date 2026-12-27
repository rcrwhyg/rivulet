# Chrome/Chromium WebRTC WHIP/WHEP checklist

This is a development-only interoperability checklist. The browser and local
cryptographic tooling are test tools and are not Rivulet runtime dependencies.

## Automated controlled Chrome check

Use the isolated, loopback-only harness instead of manually driving Chrome for
routine closeout evidence:

```bash
zig build
python3 -B scripts/interop/phase5_webrtc_browser.py \
  --pcap-out zig-out/interop/phase5-webrtc-browser.pcap
```

The harness starts one temporary-profile headless Chrome process, disables
background networking, and exchanges WHIP/WHEP offers through loopback CORS
endpoints. It verifies partial m-line rejection, Location/ETag exposure,
authenticated `application/trickle-ice-sdpfrag` PATCH with `If-Match`,
DTLS-SRTP H264 round-trip, and DELETE cleanup. It also retains the proxy pcap
and logs under `zig-out/interop/` for offline `tshark` and structural checks.

The 2026-12-08 controlled run passed with Chrome 159.0.8154.113:
`whepInbound.frames=5`, `whepInbound.bytes=2593`, `whipOutbound.frames=6`,
and both DELETE statuses `200`. Do not launch Chrome repeatedly for the same
change or use remote endpoints; keep any future run local, isolated and
low-pressure so browser security limits are not triggered.

## Local pure-Zig WHIP/WHEP media loopback

No browser is required for routine validation. Run:

```bash
zig build test
```

The test `configured WebRTC runtime loops WHIP H264 media to WHEP subscriber`
uses two deterministic loopback UDP clients to complete STUN, DTLS 1.2 and
SRTP/SRTCP, sends a padding-only RTP probe followed by an H264 keyframe through
a WHIP session, verifies the bounded shared media-pipeline GOP cache, then
attaches the WHEP subscriber late and receives the cached keyframe and P-frame
followed by live media on the second client. It also sends WHEP PLI and FIR
feedback and verifies that the WHIP publisher client receives the forwarded,
SRTCP-protected keyframe requests. This is the required local regression path;
the automated Chrome harness above is optional controlled verification, and
the steps below remain manual debugging guidance.

## WHIP browser handshake

1. Generate a temporary P-256 self-signed test certificate and raw private
   scalar with local cryptographic tooling.
2. Create a temporary Rivulet config with:
   - `control.enabled=true`
   - `webrtc.enabled=true`
   - a concrete loopback `webrtc.listen` or explicit
     `candidate_address` / `candidate_port`
   - the generated `certificate_der_hex` and `private_key_hex`
3. Start:

   ```bash
   ./zig-out/bin/rivulet --config $TMPDIR/rivulet-webrtc-interop.json --serve
   ```

4. Create a stream through `POST /v0/streams` and record its `StableId`.
5. Open `http://127.0.0.1:18600/v0/health` in Chrome/Chromium or a Playwright
   page so browser `fetch` is same-origin with the Control API.
6. In the page, create an `RTCPeerConnection`, add a send-only video
   transceiver, gather ICE candidates, and `POST` the offer to:

   ```text
   /v0/whip/<stream-id>
   ```

   with `Authorization: Bearer <token>` and
   `Content-Type: application/sdp`.
7. Verify:
   - HTTP status is `201`;
   - response has a `Location` resource URL;
   - answer contains `a=fingerprint:sha-256 ...`;
   - answer contains a standard direction attribute (`a=recvonly`);
   - `RTCPeerConnection.connectionState` becomes `connected`;
   - `iceConnectionState` becomes `connected`;
- answer echoes `a=ice-options:trickle` when offered and server-to-client RTP
  carries the negotiated BUNDLE MID header extension;
   - `/v0/metrics` shows `rivulet_webrtc_sessions 1` and
     `rivulet_webrtc_pending_sessions 0`.
8. `DELETE` the `Location` URL with bearer authorization and verify `200` plus
   `rivulet_webrtc_sessions 0` / `rivulet_webrtc_pending_sessions 0`.

The verified local run also exercises a browser-selected dynamic H.264 payload
type (for example `102`) rather than assuming payload type `96`.
