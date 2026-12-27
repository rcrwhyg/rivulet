# Shared-package extraction status

Status as of 2026-12-08. Every package below lives under
`packages/rivulet-<name>/`, uses the corresponding `.rivulet_<name>` symbol
and `rivulet_<name>` module, is at development version `0.0.0-dev`, and has no
tag or GitHub Release.

## Extracted pure-protocol packages

| Package | Scope | Dependencies |
| --- | --- | --- |
| `rivulet-rtp` | RFC 3550 RTP header, CSRC, extension and padding codec | std only |
| `rivulet-rtcp` | RFC 3550 RTCP compound SR/RR/SDES/BYE/APP codec | std only |
| `rivulet-rtp-analysis` | RTCP feedback, RTP extensions, TWCC, bandwidth, scheduling, keyframe and RTX analysis | `rivulet-rtp` |
| `rivulet-rtp-h264` | RFC 6184 H264 RTP Single NAL Unit, STAP-A, FU-A, reorder and access-unit reassembly | `rivulet-rtp` |
| `rivulet-sdp` | Shared SDP types plus constrained WebRTC and RTSP codecs | std only |
| `rivulet-stun` | RFC 5389/8489 STUN wire codec | std only |
| `rivulet-ice` | Server-side ICE-lite binding and nomination state | `rivulet-stun` |
| `rivulet-turn` | TURN helpers, TCP frame metadata and sans-I/O client control | `rivulet-stun` |
| `rivulet-turn-server` | TURN UDP/TCP allocation policy | `rivulet-stun`, `rivulet-turn` |
| `rivulet-srtp` | RFC 7714 AES-GCM SRTP/SRTCP transforms | `rivulet-rtp`, `rivulet-rtcp` |
| `rivulet-dtls-srtp` | DTLS-SRTP profile selection and key derivation | `rivulet-sdp`, `rivulet-srtp` |
| `rivulet-dtls` | DTLS 1.2 record, handshake, crypto and state core | `rivulet-sdp`, `rivulet-dtls-srtp` |
| `rivulet-rtmp` | RTMP handshake, chunking, AMF0 and command envelopes | std only |
| `rivulet-rtsp` | RTSP messages, transport and interleaved framing | `rivulet-rtp` |
| `rivulet-rtsp-session` | Sans-I/O RTSP session state machine | `rivulet-sdp`, `rivulet-rtsp` |
| `rivulet-srt` | SRT wire, handshake, AES-CTR crypto, flow, TSBPD, congestion, RTT and ACK frequency | std only |
| `rivulet-sip` | RFC 3261 SIP messages, RFC 7616 Digest authentication and INVITE/non-INVITE transactions | std only |

Development manifests use canonical sibling paths `../rivulet-<name>` only
for the approved pure-protocol dependencies shown above. Release audits reject
every `.path`, Git and submodule dependency and require approved immutable URL
plus fixed hash entries before publication.

`rivulet-sip` is the first Phase 6 pure-protocol package. It has no dependency
edges and remains sans-I/O; `libs/server` now consumes it through a local
workspace path for bounded UDP/TCP SIP transport, registrar state and minimal
signaling policy. GB28181 profiles and ONVIF remain separate.

## Approved names intentionally not created yet

- `rivulet-rtmp-session`: RTMP command/registry session lifecycle remains in
  the server/media adapter; there is no standalone pure session contract yet.
- `rivulet-srt-session`: `SrtMediaSession`, caller and rendezvous adapters bind
  media pipelines, networking, registry and metrics; keep them in the product
  layer until a pure session boundary is extracted.
- `rivulet-sdp-negotiation`: offer/answer and constrained SDP negotiation are
  already consolidated in `rivulet-sdp`; split only for a real independent
  consumer boundary.
- `rivulet-ice-agent`: full ICE agent behavior is not implemented; the current
  server-side ICE-lite core is `rivulet-ice`.
- `rivulet-turn-client`: the sans-I/O TURN client is already part of
  `rivulet-turn`; avoid a micro-package until an independent boundary exists.

No empty directories are created for deferred names. The names remain in the
ADR 0006 and `policy/deny.toml` registry so future extraction does not rename
public APIs.

## Change control

- Package names, module names and dependency edges are checked by
  `scripts/check_repository.zig`.
- Package discovery, formatting, tests, builds and cross-compilation are
  checked by `scripts/check_packages.zig`.
- Release tags and assets are never created without explicit human
  instruction; all current packages remain `0.0.0-dev`.
