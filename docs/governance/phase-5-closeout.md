# Phase 5 closeout scope and schedule

Status as of 2026-12-08: **verified**. This document records the
maintainer-approved scope for closing Phase 5, the completed evidence, and the
items explicitly deferred or blocked in the lifecycle registry.

## Standards baseline

- **SRT:** `draft-sharabayko-srt-01` (expired Internet-Draft; no RFC) and
  libsrt 1.5.x interoperability behavior. SRT is not labeled as an RFC.
- **WHIP:** RFC 9725, WebRTC-HTTP Ingestion Protocol (Proposed Standard).
- **WHEP:** `draft-ietf-wish-whep-05` (Internet-Draft, October 2026; not an
  RFC). The implementation is tested against the draft's HTTP and SDP
  requirements without claiming RFC status.
- **Supporting standards:** RFC 8489 STUN, RFC 8445 ICE, RFC 8656 TURN,
  RFC 3711/7714 SRTP (including verified RFC 7714 erratum 8083: the 96-bit
  AES-GCM master salt is right-padded with 16 zero bits before the RFC 3711
  AES-CM KDF), RFC 6347 DTLS 1.2, RFC 8831/8832 DataChannel, RFC 8285 RTP
  header extensions, RFC 8843 BUNDLE, and RFC 3264/4566/8840 SDP/trickle-ICE
  rules.

## Accepted closeout decisions

### 1. Verification evidence

- Automated/local gate: local loopback tests + independent Python and
  cryptographic protocol oracle + offline pcap decoded with `tshark -r` (no
  BPF privileges required).
- Authorized real-tool verification: one controlled local headless Chrome run
  against loopback only, official libsrt `srt-live-transmit` interoperability,
  and a minimal ffmpeg build with libsrt for SRT push/play. External tools are
  development-only and never runtime dependencies.
- Browser operations must stay local, isolated, low-pressure and must not
  trigger repeated security challenges. Results that cannot execute are
  recorded as `blocked`/`deferred`, never as passed.

### 2. WHIP/WHEP protocol scope

Implement and verify:

- `OPTIONS` + CORS preflight/response headers, including `Accept-Post`;
- WHIP `GET` resource/endpoint 2xx empty-content semantics;
- WHEP `HEAD`/profile discovery using
  `Link: <urn:ietf:params:whep>; rel="profile"`;
- session `ETag`, conditional `If-Match` checks and `PATCH`
  `application/trickle-ice-sdpfrag` trickle-ICE handling;
- partial m-line acceptance: unsupported codecs/media are returned as
  rejected m-lines with port `0` instead of failing the whole offer.

Explicitly deferred: ICE restart via PATCH (`P5-WEBRTC-ICE-RESTART`,
Phase 7/trigger), WHEP server counter-offer (`P5-WEBRTC-WHEP-COUNTEROFFER`,
trigger-only) and full ICE agent/ICE-TCP (`P5-WEBRTC-ICE-AGENT-FULL`,
Phase 7/trigger).

### 3. WebRTC codec scope

Phase 5 exit is **single H.264 video track**. Unsupported audio/video/codec
m-lines are rejected with port `0` in a valid answer. Opus/VP8/VP9/AV1,
audio tracks and multi-track expansion are deferred in
`P5-WEBRTC-CODEC-EXPANSION` (Phase 7/trigger).

### 4. Security and TURN scope

- SRT AES-CTR is the Phase 5 encryption baseline; fix TSBPD delay negotiation
  field propagation.
- SRT AES-GCM / KM refresh deferred to `P5-SRT-AES-GCM-KM-REFRESH` (Phase 7,
  impacted by authenticated retransmission design).
- TURN server UDP/TCP control and UDP relay allocations proceed; TURN client
  TCP deferred to `P5-TURN-CLIENT-TCP` (Phase 7/trigger). TURN-over-TLS/DTLS
  and TLS server transport stay blocked by ADR 0008 (`P5-TURN-TLS-DTLS`,
  `CROSS-TLS-SERVER-TRANSPORT`).
- Privileged raw ICMP socket ingestion remains `blocked` on a privileged test
  runner (`P5-ICMP-RAW-PRIVILEGED`); parser/injected tests and IPv6 extension
  header deferral are separately registered.

### 5. DataChannel scope

SCTP/DCEP/RE-CONFIG/DTLS DataChannel protocol core and bounded server adapter
remain Phase 5 verified scope. Application-level message routing into Control
API/events is deferred to `P5-WEBRTC-DATACHANNEL-APP-ROUTING` (Phase 7,
requires an explicit product API/backpressure contract).

## Phase 5 exit verification matrix

| Item | Result | Evidence |
| --- | --- | --- |
| Local interop | verified | `scripts/interop/phase5_local_interop.py` passes TURN-over-TCP, SRT none/AES-128/AES-256 oracle, official libsrt and ffmpeg checks. |
| Real libsrt | verified | `$SRT_LIVE_TRANSMIT` 1.5.7 passes handshake and media for none, AES-128, AES-256 with 250 ms negotiated TSBPD delay. |
| ffmpeg SRT | verified | Dev-only ffmpeg 9.1 (`$FFMPEG`) with libsrt 1.5.7, libx264 encoding and native H264 decoding passes encrypted push/play: AES-128 `played_frames=4`, AES-256 `played_frames=4`, `subscriber_frames_sent=6`. |
| Chrome | verified | One isolated headless Chrome 159.0.8154.113 loopback run: WHIP 201, WHEP 201, partial audio rejection, trickle PATCH 204, WHIP outbound 6 frames, WHEP `framesDecoded=5`, `bytesReceived=2593`, DELETE 200/200. |
| Wireshark/tshark | verified | tshark 5.0.1 offline pcap decode: STUN=16, DTLS=18, DTLS handshake=16, DTLS-SRTP profiles=6, SRTCP=2; structural check confirms 40 client-to-server and 26 server-to-client SRTP RTP packets, with the negotiated BUNDLE MID on all 26 server packets and 2 encrypted SRTCP packets. |
| NACK/TWCC | verified | Deterministic feedback/TWCC/RTX tests and root suite pass. |
| Malformed input | verified | Deterministic mutation/truncation suites pass across SRT, STUN, TURN and WebRTC transport. |
| SRT TSBPD negotiation | verified | Exact HSREQ/HSRSP delay tests and loopback negotiation evidence (listener 250 ms receive delay, peer 300/120 ms maximum) pass. |
| WHIP/WHEP HTTP | verified | Root router/HTTP tests cover CORS, OPTIONS, Accept-Post, WHIP GET, WHEP HEAD profile Link, ETag/If-Match, trickle PATCH and partial m-line order. |

All other known work is assigned in `docs/governance/lifecycle.json`; no item
is removed when a gate closes.

## Closeout interoperability fixes

Real-tool verification uncovered and closed three protocol issues:

- **RFC 7714 SRTCP wire order:** AES-GCM SRTCP now emits
  `RTCP first 8 bytes || ciphertext || authentication tag || ESRTCP(E|index)`
  as required by RFC 7714 Section 9.2. Official AES-128 and AES-256 encrypted
  vectors are covered in `packages/rivulet-srtp`.
- **SRT initial sequence negotiation:** listener HSRSP and rejection messages
  now advertise the listener's configured first data-packet sequence number;
  `CallerHandshake` records the listener ISN for receive-window
  initialization. Session activity timers are anchored at establishment so
  the first keepalive is not emitted spuriously.
- **BUNDLE RTP identification:** WHEP server-to-client RTP now carries the
  negotiated `urn:ietf:params:rtp-hdrext:sdes:mid` one-byte header extension.
  This is required for Chrome to associate unsignaled SSRCs with the BUNDLE
  m= section after MID negotiation.

## Remaining lifecycle dispositions

No Phase 5 exit-matrix item remains `in_progress`. The following items remain
explicitly deferred or blocked in `docs/governance/lifecycle.json` with
review triggers:

- deferred: `PKG-RIVULET-SDP-NEGOTIATION`, `PKG-RIVULET-ICE-AGENT`,
  `PKG-RIVULET-TURN-CLIENT`, `PKG-RIVULET-SRT-SESSION`,
  `P5-SRT-AES-GCM-KM-REFRESH`, `P5-SRT-AES-192`, `P5-SRT-CLI-CALLER`,
  `P5-WEBRTC-ICE-RESTART`, `P5-WEBRTC-CODEC-EXPANSION`,
  `P5-WEBRTC-ICE-AGENT-FULL`, `P5-WEBRTC-DATACHANNEL-APP-ROUTING`,
  `P5-WEBRTC-WHEP-COUNTEROFFER`, `P5-TURN-CLIENT-TCP`,
  `P5-TURN-EXTERNAL-INTEROP`, `P5-ICMP-IPV6-EXT`,
  `P5-REALNET-CONGESTION`, `P5-FUZZ-COVERAGE-GUIDED`, `P5-SOAK`;
- blocked: `P5-TURN-TLS-DTLS` (ADR 0008 / TLS server transport) and
  `P5-ICMP-RAW-PRIVILEGED` (privileged runner).

No tag, push, or GitHub Release was created during closeout.
