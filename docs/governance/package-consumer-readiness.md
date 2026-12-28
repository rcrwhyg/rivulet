# Batch A External Consumer Package Readiness

Status: reviewed baseline as of 2026-12-08.
Scope: downstream validation targets R01-R04 from the confirmed external
consumer. This document assesses Rivulet packages against those targets; it
does not define Rivulet's package catalog. Package scope and boundaries are
governed by Rivulet Media Server capabilities and ADR 0012. It does not copy
consumer-specific schemas, policies or product types.

## Confirmed Consumer Scope

The confirmed external consumer has frozen its own RTC/streaming protocol
implementation and requires independent Rivulet packages for:

- R01: RTP/RTCP wire formats, extensions, feedback and RTX;
- R02: RTP/RTCP session analysis;
- R03: structured SDP codec;
- R04: STUN/ICE/TURN wire formats.

It does not request `rivulet-media`, `rivulet-net`, `rivulet-server`,
`rivulet-config`, registry, observability or media-pipeline packages for this
batch. Cryptography and DTLS/SRTP are later optional batches.

External requirements are downstream validation targets. Adding or splitting a
public package still requires a concrete Rivulet Media Server runtime need, a
coherent complete capability, and a real decoupling benefit under ADR 0012.

## General Release Gates

| Gate | Current position | Required before publication |
| --- | --- | --- |
| Independent package manifest | All reviewed packages have `build.zig.zon`, README, CHANGELOG, licenses, NOTICE and provenance | Pass |
| Pure-Zig / no runtime dependency | Reviewed packages use only `std` and approved sibling packages | Pass |
| Package-scoped tests and builds | All 12 packages pass independent fmt/test/build and Windows/FreeBSD cross-build checks | Pass |
| Path-free published manifests | Wave 1 candidates (`rivulet-rtp`, `rivulet-sdp`, `rivulet-stun`) have no package dependencies; dependent packages use `../rivulet-*` development paths | **Blocked until dependencies are published with URL plus fixed hash** |
| Public API ownership and limits | Explicit allocators, borrowed/owned slices, bounded tables and no product APIs are present | Partially pass; gaps below |
| Unknown-field and diagnostic model | Raw payload/attribute slices exist in several codecs | **Incomplete**; gaps below |
| Protocol baseline documentation | Package READMEs state scopes and RFC references | Needs citation review; REMB and some scope labels are mixed with RFC references |
| Deterministic/mutation/fuzz coverage | All packages have deterministic tests and mutation checks | Extend per requirement below |
| Published archive and clean consumer | Local dry-run tooling exists | **Not started**; no tag or Release exists |

## R01: RTP/RTCP Wire, Extension, Feedback and RTX

| Requirement area | Current public surface | Gap | Release wave |
| --- | --- | --- | --- |
| RTP fixed header, CSRC, padding and extension bytes | `rivulet-rtp`: `Packet`, `Extension`, `Outbound`, `parse`, `encode` | `Packet` exposes decoded fields and raw extension/payload slices but no explicit header/section offsets or stable diagnostic fields; no strict/lenient validation option | Wave 1 after gap fix |
| Unknown RTP extension profiles | `Extension.profile` and `Extension.bytes` preserve any 16-bit profile and raw bytes | Add explicit offset/raw-view documentation and tests for unknown profiles; no generic extension semantics | Wave 1 after gap fix |
| RTP/RTCP distinction helper | No public RFC 5761 helper found in `rivulet-rtp` | Add a context-explicit helper in `rivulet-rtp` (for example alongside `rivulet_rtp.rtcp`) before availability | Wave 1 after decision |
| RTCP compound parsing and encoding | `rivulet-rtp.rtcp`: `PacketType`, `Packet`, `Compound`, `parseCompound`, `encodeCompound`; SR, RR, SDES, BYE and APP | `PacketType.fromRaw` rejects every unknown packet type with `UnsupportedPacketType`; no raw/unknown packet preservation or packet offsets; reduced-size RTCP behavior is not explicitly documented or policy-controlled | Wave 1 after gap fix |
| RTP/RTCP feedback codecs | `rivulet-rtp.rtcp.feedback`: NACK, PLI, REMB and FIR encode/parse helpers | ADR 0012 keeps feedback codecs in `rivulet-rtp`; unknown feedback formats are rejected; parsed summaries expose no packet offsets/raw view; REMB is a draft-era format and must not be labeled as an RFC alongside RFC-defined feedback | Wave 1 after gap fix |
| RFC 5285 header extensions | `rivulet-rtp.header_extensions` and `extension_map`: one-byte/two-byte encode/find | Preserve unknown IDs and raw elements; add offset/diagnostic visibility and package-boundary tests | Wave 1 after gap fix |
| RFC 4588 RTX | `rivulet-rtp.rtx`: encode/decode and sequence matching | Keep independent of media pipeline; add explicit field offsets, unknown/truncated diagnostics and deterministic vectors | Wave 1 after gap fix |
| TWCC and bandwidth feedback | `rivulet-rtp.rtcp.twcc` for status encoding and `rivulet-rtp.bandwidth` for control | Keep both in `rivulet-rtp`; verify RFC 8888 status/citation and malformed chunk diagnostics | Wave 1 after gap fix |

## R02: RTP/RTCP Session Analysis

| Requirement area | Current public surface | Gap | Release wave |
| --- | --- | --- | --- |
| Sequence and timestamp unwrapping | No general public RTP timestamp/sequence unwrapping analyzer found | Implement bounded wrap-aware state with injected time/randomness | Wave 1 after R02 gap fix |
| Loss, duplicate, reorder and arrival statistics | `rivulet-rtp` has `rtcp_schedule`, `bandwidth`, `keyframe` and `rtx_suppression` controllers | No complete per-SSRC receiver/sender analyzer with packet/byte counters, gaps, duplicates, reordering, jitter or arrival intervals | Wave 1 after R02 gap fix |
| SSRC/CSRC and RTP/RTCP correlation | `rivulet-rtp` has controllers and fixed-size maps | No general bounded SSRC/CSRC table, SR/RR lookup, NTP/RTP timestamp conversion snapshot or report-field analysis API | Wave 1 after R02 gap fix |
| Analysis events and snapshots | Existing controllers expose internal state only | Define deterministic events and caller-owned/borrowed snapshot views without sockets, timers or media types | Wave 1 after R02 gap fix |
| Time and randomness injection | RTCP scheduling and controllers accept explicit timestamps/config | Expand to all metrics/gap/replay timing; no wall-clock or random reads inside the analyzer | Wave 1 after R02 gap fix |

ADR 0012 consolidated RTCP, feedback/TWCC, header extensions, RTX and the
stateful controllers into `rivulet-rtp` as `rtcp`, `rtcp_schedule`, `bandwidth`,
`keyframe` and `rtx_suppression`. The remaining R02 work is the complete
session analyzer inside `rivulet-rtp`, not a package boundary decision.

## R03: Structured SDP

| Requirement area | Current public surface | Gap | Release wave |
| --- | --- | --- | --- |
| Generic session/media model | `rivulet-sdp`: `webrtc.parseOffer*`, `buildAnswer`, `validateTrickleIceFragment`; `rtsp.parse`, `rtsp.build` | Current parser is constrained to WebRTC/WHIP/WHEP and RTSP RTP/AVP subsets; no generic RFC 8866 session model for all media/attributes | Wave 1 after gap fix |
| Unknown lines, attributes and order | Known fields are parsed into typed structs | Unknown session/media lines and unknown `a=`/`b=`/other properties are ignored or discarded; no raw line order/preservation API | Wave 1 after gap fix |
| Structured access and diagnostics | Typed track/extensions/ICE fields; errors are error names | Add line/field offsets, limit diagnostics, explicit strict/lenient behavior and borrowed raw-line views | Wave 1 after gap fix |
| Resource bounds | `types.zig` bounds tracks, media, codecs, extensions and ICE credentials | Extend limits and document behavior for total bytes/lines, unknown attributes and rejected media | Wave 1 after gap fix |
| Compatibility | Existing WebRTC/RTSP APIs and tests pass (17 test declarations) | Keep existing constrained APIs compatible while adding generic decoder/view; do not import media/network/server types | Wave 1 after gap fix |

## R04: STUN/ICE/TURN Wire Formats

| Requirement area | Current public surface | Gap | Release wave |
| --- | --- | --- | --- |
| STUN header, method/class, transaction and attributes | `rivulet-stun`: `Message`, `Attribute`, `AttributeIterator`, `parseExact`, `parsePrefix`, `encodeMessageType`, `Builder` | Unknown attributes are preserved as borrowed type/value entries; `Method.fromRaw` rejects unknown methods and no generic raw method field exists; attribute entries expose no numeric offset span | Wave 1 after gap fix |
| XOR address, error code, integrity and fingerprint | `parseMappedAddress`, `parseXorMappedAddress`, `parseErrorCode`, `validateMessageIntegrity`, `validateFingerprint`, `addAddress`, `addXorAddress`, `addMessageIntegrity`, `addFingerprint` | Add explicit offset/diagnostic results and malformed/duplicate-attribute coverage where missing | Wave 1 after gap fix |
| ICE attributes and unknown comprehension-required handling | ICE constants in `rivulet-stun`; `collectUnknownBindingAttributes` and 420 response generation live in `rivulet-ice` | The R04 pure wire layer needs an ICE-attribute validation/unknown-required surface that does not require importing the ICE-lite state machine | Wave 1/2 boundary decision |
| TURN attributes and framing | `rivulet-turn.attributes` and `rivulet-turn.framing`: lifetime, transport, address family, peer/relayed address, channel number/data, even-port, reservation token, TCP frame header, address/ICMP error, long-term credential key; `rivulet-turn.client` and `rivulet-turn.server` own state | ADR 0012 keeps TURN as one capability package; add offset/unknown-field handling in `attributes`/`framing` without introducing another public package | Wave 2 after gap fix |
| ICE/TURN state machines | `rivulet-ice.IceLiteSession`; `rivulet-turn.client.TurnClient`; `rivulet-turn.server.TurnServer` | Not part of Batch A R04; keep stateful behavior behind explicit submodules of the owning packages and do not split or add packages for codec-only consumers | Batch B / R05 |

## Release Waves and Blocking Decisions

1. **Wave 1, zero package dependencies:** `rivulet-rtp`, `rivulet-sdp`,
   `rivulet-stun`, after the R01/R03/R04 and R02 analyzer gaps are closed.
2. **Wave 2, after Wave 1 URL-plus-hash releases:** `rivulet-ice` and
   `rivulet-turn`, which depend on `rivulet-stun`. Development path
   dependencies must be replaced with published URL-plus-fixed-hash entries
   before any Wave 2 tag or release. R02 work remains inside `rivulet-rtp`.
3. **Not Batch A:** `rivulet-rtp-h264`, `rivulet-srtp`, `rivulet-dtls`,
   `rivulet-rtmp`, `rivulet-rtsp`, `rivulet-srt` and `rivulet-sip`, plus the
   full stateful portions of `rivulet-ice` and `rivulet-turn`; they are
   evaluated in later batches.

No package in this matrix is publishable yet. The first actionable changes
must be defined in separate implementation plans for R01/R02, R03 and R04;
do not add consumer-specific code or expand beyond the 12-package set in
ADR 0012.

## Verification Commands

Run for each package after changes:

```bash
cd packages/<package>
zig fmt --check .
zig build test
zig build
zig build -Dtarget=x86_64-windows-gnu
zig build -Dtarget=x86_64-freebsd
```

Repository-level checks:

```bash
zig fmt --check apps libs tests scripts packages build.zig
zig run scripts/check_repository.zig -- pre-commit
zig run scripts/check_repository.zig -- typos
zig run scripts/check_repository.zig -- structure
zig run scripts/check_repository.zig -- deny
zig run scripts/check_lifecycle.zig
git diff --check
```
