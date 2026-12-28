# ADR 0012: Package scope and capability boundaries

## Status

Accepted

Standards note: RFC 8285 obsoletes RFC 5285. The RFC 5285 reference in
Decision item 4 is retained as historical wording; the current `rivulet-rtp`
extension baseline is RFC 8285.

## Context

Rivulet Media Server shares reusable protocol and security capabilities through
packages. Package boundaries must serve the media server's own runtime needs,
not create general-purpose tools or capabilities outside that scope. External
projects consume Rivulet packages; their requests do not define Rivulet's
package catalog.

Earlier extraction followed protocol standards and source modules too closely.
It produced small packages such as RTCP separate from RTP, state controllers
separate from RTP/RTCP, a separate TURN server package, and speculative names
that were approved before any concrete server or decoupling need existed.

## Decision

1. A public package must represent a coherent capability directly used by a
   Rivulet Media Server runtime path. A split is allowed only for a real
   decoupling benefit such as a shared protocol base, an optional codec or
   security layer, or independently evolving state.
2. External consumers are downstream users. Do not create packages, adapters or
   tools solely for an external project or hypothetical consumer.
3. The active public package set is 12 packages:
   - `rivulet-rtp`
   - `rivulet-rtp-h264`
   - `rivulet-sdp`
   - `rivulet-stun`
   - `rivulet-ice`
   - `rivulet-turn`
   - `rivulet-srtp`
   - `rivulet-dtls`
   - `rivulet-rtsp`
   - `rivulet-rtmp`
   - `rivulet-srt`
   - `rivulet-sip`
4. `rivulet-rtp` is the complete RTP/RTCP media transport package, including
   RTCP feedback, TWCC, RFC 5285 header extensions/maps, RFC 4588 RTX helpers
   and stateful scheduling, bandwidth, keyframe-request and RTX-suppression
   controllers. `rivulet-rtp-h264` remains separate because an optional codec
   payload binding is a real decoupling boundary.
5. `rivulet-turn` is the complete TURN package with `client` and `server`
   submodules plus shared `attributes` and `framing` helpers. It replaces the
   retired `rivulet-turn-server` package.
6. `rivulet-dtls` includes DTLS-SRTP keying and owns its fingerprint type.
   Mapping SDP fingerprints to DTLS fingerprints belongs in the WebRTC adapter,
   not in the DTLS package.
7. The following speculative names are retired from the active registry:
   `rivulet-rtcp`, `rivulet-rtp-analysis`, `rivulet-turn-server`,
   `rivulet-sdp-negotiation`, `rivulet-ice-agent`, `rivulet-turn-client`,
   `rivulet-rtmp-session` and `rivulet-srt-session`. Add a public package only
   when the media server needs it and a concrete decoupling boundary exists.
8. Package and public module names must use specific protocol or capability
   names. Vague components such as `wire`, `codec`, `core`, `common`, `shared`,
   `util`, `tool` and `misc` are forbidden.
9. Media pipelines, networking/event loops, configuration, registries,
   observability and product-specific session adapters remain in `libs/` or
   downstream projects, not in public protocol packages.

## Consequences

- The public package count is reduced from 15 to 12 and no speculative names
  remain pre-approved.
- Each package represents a complete media-server capability while preserving
  reusable protocol boundaries.
- Package dependency edges are simpler: RTP/RTCP and TURN client/server no
  longer require separate public packages; DTLS no longer depends on SDP.
- Repository policy rejects unapproved package names and vague naming
  components.
