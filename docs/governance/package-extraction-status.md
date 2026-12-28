# Shared-package extraction status

Status as of 2026-12-28. Every package below lives under
`packages/rivulet-<name>/`, uses the corresponding `.rivulet_<name>` symbol
and `rivulet_<name>` module, is at development version `0.0.0-dev`, and has no
tag or GitHub Release.

## Extracted pure-protocol packages

| Package | Scope | Dependencies |
| --- | --- | --- |
| `rivulet-rtp` | Complete RTP/RTCP media transport: RFC 3550, RFC 4585/5104 feedback, TWCC, RFC 5285 extensions/maps, RFC 4588 RTX and stateful transport controllers | std only |
| `rivulet-rtp-h264` | RFC 6184 H264 RTP Single NAL Unit, STAP-A, FU-A, reorder and access-unit reassembly | `rivulet-rtp` |
| `rivulet-sdp` | Shared SDP types plus constrained WebRTC and RTSP codecs | std only |
| `rivulet-stun` | RFC 5389/8489 STUN message codec | std only |
| `rivulet-ice` | Server-side ICE-lite binding and nomination state | `rivulet-stun` |
| `rivulet-turn` | TURN attributes, framing, client control and server allocation policy | `rivulet-stun` |
| `rivulet-srtp` | RFC 7714 AES-GCM SRTP/SRTCP transforms | `rivulet-rtp` |
| `rivulet-dtls` | DTLS 1.2 record, handshake, crypto, state and DTLS-SRTP keying | `rivulet-srtp` |
| `rivulet-rtmp` | RTMP handshake, chunking, AMF0 and command envelopes | std only |
| `rivulet-rtsp` | RTSP messages, transport, interleaved framing and session state | `rivulet-rtp`, `rivulet-sdp` |
| `rivulet-srt` | SRT framing, handshake, AES-CTR crypto, flow, TSBPD, congestion, RTT and ACK frequency | std only |
| `rivulet-sip` | RFC 3261 SIP messages, RFC 7616 Digest authentication and INVITE/non-INVITE transactions | std only |

Development manifests use canonical sibling paths `../rivulet-<name>` only
for the approved pure-protocol dependencies shown above. Release audits reject
every `.path`, Git and submodule dependency and require approved immutable URL
plus fixed hash entries before publication.

## Consolidated boundaries

ADR 0011 and ADR 0012 consolidated thin package boundaries while keeping all
protocol behavior and tests:

- `rivulet-dtls-srtp` is now the `dtls_srtp` submodule of `rivulet-dtls`.
- `rivulet-rtsp-session` is now the `session` submodule of `rivulet-rtsp`.
- `rivulet-rtcp` and `rivulet-rtp-analysis` are now RTP/RTCP submodules and
  controllers inside `rivulet-rtp`.
- `rivulet-turn-server` is now the `server` submodule of `rivulet-turn`,
  alongside explicit `attributes`, `framing` and `client` modules.

The active public package set is therefore 12 packages.

`rivulet-sip` is the first Phase 6 pure-protocol package. It has no dependency
edges and remains sans-I/O; `libs/server` now consumes it through a local
workspace path for bounded UDP/TCP SIP transport, registrar state and minimal
signaling policy. GB28181 profiles and ONVIF remain separate.

## Scope control

No speculative package names are pre-approved. A new public package requires
all of: a concrete Rivulet Media Server runtime need, a coherent complete
capability, and a real decoupling benefit. External consumer requests,
hypothetical session/tool packages and generic component names do not qualify.
The active registry in ADR 0006 and `policy/deny.toml` matches the 12 packages
above; ADR 0012 documents the retired names and naming rules.

## Change control

- Package names, module names and dependency edges are checked by
  `scripts/check_repository.zig`.
- Package discovery, formatting, tests, builds and cross-compilation are
  checked by `scripts/check_packages.zig`.
- Release tags and assets are never created without explicit human
  instruction; all current packages remain `0.0.0-dev`.
