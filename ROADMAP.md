# Rivulet Roadmap

This roadmap records engineering phases and gates. It is not a release
promise or a schedule of calendar dates. The machine-readable source of truth
is [`docs/governance/lifecycle.json`](docs/governance/lifecycle.json).

## Phase 0: Repository and governance

- public repository setup, CI, repository rules and supply-chain checks;
- licenses, notices, ADRs, package policy and lifecycle registry;
- tag-driven, manually approved package release workflow.

## Phase 1: Network and media kernels

- portable TCP/UDP sessions, packet ownership, buffers, backpressure and
  bounded timers;
- frame, track, stream, producer/consumer, ring-buffer and GOP-cache
  primitives;
- a native OS event-loop backend remains a Phase 7 hardening decision.

## Phase 2: Control plane

- validated JSON configuration and schema;
- Control API v0, event history, SSE and metrics;
- configuration, lifecycle and observability integration.

## Phase 3: RTMP and RTSP

- sans-I/O RTMP handshake, chunk, AMF0 and command cores;
- sans-I/O RTSP messages, transport, interleaved framing and session state;
- live RTMP/RTSP product listeners remain Phase 7 integration work.

## Phase 4: Containers and delivery

- MP4/fMP4, MPEG-TS/PS, FLV, HLS/LL-HLS and recording recovery primitives;
- deterministic malformed-input and fixture validation;
- live HLS delivery remains a Phase 7 product-integration item.

## Phase 5: Low-latency transport

- SRT wire, handshake, flow, TSBPD, congestion and AES-CTR cores;
- WebRTC SDP, ICE-lite, TURN, DTLS, SRTP/SRTCP, SCTP and DataChannel cores;
- CLI transport adapters and loopback/interoperability validation.

## Phase 6: Surveillance protocols

- SIP core, transport and registrar integration;
- bounded GB28181 signaling/query client and RTP/MPEG-PS media path;
- bounded ONVIF Profile S, WS-Discovery and Stream URI subset;
- physical GB28181 and external ONVIF device/VMS certification remain
  separately blocked gates.

## Phase 7: Production hardening

- coverage-guided fuzzing, long-duration soak tests, fault injection, slow
  consumers, connection churn, disk pressure and recovery checks;
- reproducible handshake, media, transport and buffer-effect benchmarks;
- native OS event-loop and server connection hardening;
- live product integration as separately approved milestones;
- stream lease, source lock, relay consumer, control-plane event and edge
  policy clustering interfaces;
- SBOM, license report, migration policy, reproducible release artifacts and
  protected release automation.

## Consumer-driven Batch A

The confirmed external consumer's Batch A scope is:

1. RTP/RTCP wire formats, extensions, feedback and RTX;
2. RTP/RTCP session analysis;
3. structured SDP;
4. STUN/ICE/TURN wire formats.

See
[`docs/governance/package-consumer-readiness.md`](docs/governance/package-consumer-readiness.md)
for current package coverage and gaps. Package publication follows immutable
`0.x.y` SemVer, explicit maintainer instruction, fixed archive hashes and
strict URL-plus-hash dependencies.
