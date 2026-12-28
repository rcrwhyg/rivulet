# Shared-package extraction status

Status as of 2026-12-28. Every package below lives under
`packages/rivulet-<name>/`, uses the corresponding `.rivulet_<name>` symbol
and `rivulet_<name>` module, is at development version `0.0.0-dev`, and has no
tag or GitHub Release.

## Extracted pure-protocol packages

| Package | Scope | Dependencies |
| --- | --- | --- |
| `rivulet-rtp` | RFC 3550 RTP, RFC 5285 header extensions/maps and RFC 4588 RTX helpers | std only |
| `rivulet-rtcp` | RFC 3550 RTCP, RTCP feedback and TWCC wire codecs | std only |
| `rivulet-rtp-analysis` | Stateful bandwidth, RTCP scheduling, keyframe and RTX suppression controllers | `rivulet-rtcp` |
| `rivulet-rtp-h264` | RFC 6184 H264 RTP Single NAL Unit, STAP-A, FU-A, reorder and access-unit reassembly | `rivulet-rtp` |
| `rivulet-sdp` | Shared SDP types plus constrained WebRTC and RTSP codecs | std only |
| `rivulet-stun` | RFC 5389/8489 STUN wire codec | std only |
| `rivulet-ice` | Server-side ICE-lite binding and nomination state | `rivulet-stun` |
| `rivulet-turn` | TURN wire and client submodules | `rivulet-stun` |
| `rivulet-turn-server` | TURN UDP/TCP allocation policy | `rivulet-stun`, `rivulet-turn` |
| `rivulet-srtp` | RFC 7714 AES-GCM SRTP/SRTCP transforms | `rivulet-rtp`, `rivulet-rtcp` |
| `rivulet-dtls` | DTLS 1.2 record, handshake, crypto, state and DTLS-SRTP keying | `rivulet-sdp`, `rivulet-srtp` |
| `rivulet-rtmp` | RTMP handshake, chunking, AMF0 and command envelopes | std only |
| `rivulet-rtsp` | RTSP messages, transport, interleaved framing and session state | `rivulet-rtp`, `rivulet-sdp` |
| `rivulet-srt` | SRT wire, handshake, AES-CTR crypto, flow, TSBPD, congestion, RTT and ACK frequency | std only |
| `rivulet-sip` | RFC 3261 SIP messages, RFC 7616 Digest authentication and INVITE/non-INVITE transactions | std only |

Development manifests use canonical sibling paths `../rivulet-<name>` only
for the approved pure-protocol dependencies shown above. Release audits reject
every `.path`, Git and submodule dependency and require approved immutable URL
plus fixed hash entries before publication.

## Consolidated boundaries

ADR 0011 retired two thin public package boundaries while keeping all protocol
behavior and tests:

- `rivulet-dtls-srtp` is now the `dtls_srtp` submodule of `rivulet-dtls`.
- `rivulet-rtsp-session` is now the `session` submodule of `rivulet-rtsp`.
- `rivulet-rtp-analysis` keeps only stateful analysis/control controllers;
  wire codecs live in `rivulet-rtp` and `rivulet-rtcp`.
- `rivulet-turn` keeps one package with explicit `wire` and `client`
  submodules.

The public package count is therefore 15.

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
  `rivulet-turn.client`; avoid a micro-package until an independent boundary
  exists.

No empty directories are created for deferred names. The names remain in the
ADR 0006 and `policy/deny.toml` registry so future extraction does not rename
public APIs; ADR 0011 retired `rivulet-dtls-srtp` and
`rivulet-rtsp-session` from that active registry.

## Change control

- Package names, module names and dependency edges are checked by
  `scripts/check_repository.zig`.
- Package discovery, formatting, tests, builds and cross-compilation are
  checked by `scripts/check_packages.zig`.
- Release tags and assets are never created without explicit human
  instruction; all current packages remain `0.0.0-dev`.
