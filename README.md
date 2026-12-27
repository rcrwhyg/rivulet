# Rivulet Media Server

Rivulet is an independent, pure-Zig streaming media server and reusable
library family. Runtime code has no third-party C/C++ dependency and protocol
cores remain sans-I/O so they can be tested with deterministic bytes, timers
and events.

- Product name: **Rivulet Media Server**
- Short name: **Rivulet**
- CLI: **rivulet**
- Repository: `rcrwhyg/rivulet`
- License: **Apache-2.0 OR MIT**
- Status: **development preview; all shared packages remain `0.0.0-dev` and
  no package release has been published**

## Current status

Rivulet currently provides:

- portable network-loop, timer, socket, packet, buffer and backpressure
  primitives;
- frame, track, stream, producer/consumer, ring-buffer, GOP-cache and
  media-pipeline kernels;
- JSON configuration with validation, schema and example document;
- Control API v0 routing, event history, SSE delivery and Prometheus text
  metrics;
- sans-I/O RTMP, RTSP, RTP, RTCP, SDP, STUN, ICE-lite, TURN, DTLS, SRTP, SRT,
  SIP, GB28181 and ONVIF protocol cores and adapters;
- MP4/fMP4, MPEG-TS/PS, FLV, HLS/LL-HLS and recording recovery primitives;
- optional CLI transport adapters for SRT, WebRTC HTTP signaling, TURN UDP/TCP,
  bounded SIP UDP/TCP, GB28181 signaling and ONVIF HTTP/SOAP plus
  WS-Discovery.

Phase 5 verification is recorded in
[`docs/governance/phase-5-closeout.md`](docs/governance/phase-5-closeout.md).
Bounded automated Phase 6 subsets are recorded in
[`docs/governance/phase-6-sip-milestone.md`](docs/governance/phase-6-sip-milestone.md),
[`docs/governance/phase-6-gb28181-signaling.md`](docs/governance/phase-6-gb28181-signaling.md),
[`docs/governance/phase-6-gb28181-media.md`](docs/governance/phase-6-gb28181-media.md)
and [`docs/governance/phase-6-onvif.md`](docs/governance/phase-6-onvif.md).
Physical GB28181 device certification and external ONVIF device/VMS
certification remain separate blocked gates.

## Current boundaries

- RTMP, RTSP and HLS remain sans-I/O protocol cores; the CLI does not yet
  expose live RTMP/RTSP/HLS media listeners.
- ONVIF `GetStreamUri` returns the configured URI; it does not yet start a
  live RTSP media session.
- TLS server transport selection is explicitly deferred by
  [`docs/adr/0008-std-crypto-and-tls-direction.md`](docs/adr/0008-std-crypto-and-tls-direction.md).
  All current network adapters are plaintext.
- External development tools are used only for optional interoperability
  checks and are never runtime or build dependencies.
- No tag, package archive or GitHub Release exists yet. Publication requires
  explicit maintainer instruction and the protected release workflow.

## Shared packages

Seventeen approved pure-protocol packages live under `packages/rivulet-*`.
They have independent manifests, tests, changelogs, licenses, notices and
provenance records, and each must pass Linux/macOS tests plus Windows and
FreeBSD cross-compilation.

| Package | Scope |
| --- | --- |
| `rivulet-rtp` | RFC 3550 RTP packet, CSRC, extension and padding codec |
| `rivulet-rtcp` | RFC 3550 RTCP compound SR/RR/SDES/BYE/APP codec |
| `rivulet-rtp-analysis` | RTCP feedback, RTP extensions, TWCC, RTX and scheduling helpers |
| `rivulet-rtp-h264` | RFC 6184 H.264 RTP payload and Annex B access-unit structure |
| `rivulet-sdp` | Structured SDP types and constrained WebRTC/RTSP codecs |
| `rivulet-stun` | RFC 5389/8489 STUN wire codec |
| `rivulet-ice` | Bounded server-side ICE-lite binding and nomination state |
| `rivulet-turn` | TURN wire helpers and sans-I/O client control state |
| `rivulet-turn-server` | TURN UDP/TCP allocation and relay policy core |
| `rivulet-srtp` | RFC 7714 AES-GCM SRTP/SRTCP transforms |
| `rivulet-dtls-srtp` | DTLS-SRTP profile binding and key derivation |
| `rivulet-dtls` | DTLS 1.2 record, handshake, crypto and X.509 core |
| `rivulet-rtmp` | RTMP handshake, chunk, AMF0 and command core |
| `rivulet-rtsp` | RTSP messages, transport negotiation and interleaved framing |
| `rivulet-rtsp-session` | Sans-I/O RTSP session state |
| `rivulet-srt` | SRT wire, handshake, AES-CTR, flow, TSBPD and congestion core |
| `rivulet-sip` | RFC 3261 SIP messages, Digest authentication and transactions |

All packages remain at `0.0.0-dev`. Development manifests may use canonical
workspace sibling paths; release audits reject path, Git and submodule
dependencies and require approved URL plus fixed hash entries. Five approved
names are intentionally not created until a concrete consumer boundary
justifies them; see
[`docs/governance/package-extraction-status.md`](docs/governance/package-extraction-status.md).

## Workspace layout

```text
apps/rivulet/              native CLI and service composition
apps/rivulet-tools/        development-only format/media validators
docs/                      architecture, decisions, governance and roadmap
libs/core/                 IDs, version, errors and primitive model types
libs/net/                  transport and event-scheduling abstractions
libs/media/                frames, tracks, streams, ring buffers and pipelines
libs/config/               validated JSON configuration and schema
libs/observability/        event history and metrics
libs/protocols/            protocol adapters and media bridges
libs/formats/              container and delivery primitives
libs/crypto-transport/     SRT/WebRTC transport composition
libs/server/               Control API and network service adapters
packages/rivulet-*/        independently versioned protocol packages
policy/                    dependency and package allowlist policy
scripts/                   governance, packaging and loopback interop tools
tests/                     golden bytes, mutation and integration tests
```

## Build and test

Use Zig 0.17.1. The workspace has no runtime package downloads.

```bash
zig fmt --check apps libs tests scripts packages build.zig
zig build test
zig build
./scripts/check_pure_zig.sh
zig run scripts/check_repository.zig -- pre-commit
zig run scripts/check_repository.zig -- typos
zig run scripts/check_repository.zig -- structure
zig run scripts/check_repository.zig -- deny
zig run scripts/check_lifecycle.zig
zig run scripts/check_packages.zig -- --fmt
zig run scripts/check_packages.zig -- --test
zig run scripts/check_packages.zig -- --build
zig run scripts/check_packages.zig -- --cross
```

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md): system boundaries and component map
- [`ROADMAP.md`](ROADMAP.md): phased engineering roadmap and current gates
- [`docs/playbook/00-overview.md`](docs/playbook/00-overview.md): engineering
  overview and design principles
- [`docs/adr/0001-project-name-and-license.md`](docs/adr/0001-project-name-and-license.md):
  architecture decision records
- [`docs/governance/project-lifecycle.md`](docs/governance/project-lifecycle.md):
  lifecycle registry guide and deferred gates
- [`docs/governance/github-repository-rules.md`](docs/governance/github-repository-rules.md):
  repository rules, protected release environment and supply-chain settings
- [`docs/governance/package-consumer-readiness.md`](docs/governance/package-consumer-readiness.md):
  Batch A shared-package readiness matrix
- [`SECURITY.md`](SECURITY.md): security reporting and cryptographic policy
- [`CONTRIBUTING.md`](CONTRIBUTING.md): contribution and dependency rules

## License

Original Rivulet code and documentation are dual-licensed under Apache-2.0 OR
MIT; see `LICENSE-APACHE`, `LICENSE-MIT` and `NOTICE`. No third-party runtime
dependency is currently adopted.
