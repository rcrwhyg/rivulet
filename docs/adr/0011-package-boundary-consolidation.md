# ADR 0011: Package boundary consolidation

## Status

Accepted

Amended by ADR 0012: the 15-package freeze and `rivulet_turn.wire` submodule
naming are superseded by the 12-package capability set and explicit
`client`/`server`/`attributes`/`framing` submodules.

Standards note: RFC 8285 obsoletes RFC 5285. The RFC 5285 reference in
Decision item 3 is retained as historical wording; the current `rivulet-rtp`
extension baseline is RFC 8285.

## Context

All shared packages currently live in one monorepo. The initial extraction
produced 17 public packages, including thin glue and state packages whose
boundaries were inherited from internal source files rather than independent
consumer needs. This increased release and dependency-pin overhead and left
wire codecs mixed with stateful analysis controllers.

## Decision

1. Retire `rivulet-dtls-srtp` as a public package. Its DTLS-SRTP profile,
   fingerprint and RFC 7714 key-derivation contract move into `rivulet-dtls`
   as the `dtls_srtp` submodule. `rivulet-dtls` depends on `rivulet-sdp` and
   `rivulet-srtp`.
2. Retire `rivulet-rtsp-session` as a public package. Its sans-I/O session
   state machine moves into `rivulet-rtsp` as the `session` submodule.
   `rivulet-rtsp` depends on `rivulet-rtp` and `rivulet-sdp`.
3. Keep RTP/RTCP wire codecs with their protocols: `rivulet-rtp` owns RFC 5285
   header extensions/maps and RFC 4588 RTX helpers, and `rivulet-rtcp` owns
   RTCP feedback and TWCC wire codecs. `rivulet-rtp-analysis` retains only
   stateful analysis/control controllers and depends on `rivulet-rtcp`.
4. Keep `rivulet-turn` as one package, with explicit `wire` and `client`
   submodules. `rivulet-turn-client` remains an uncreated, deferred name until
   an independent consumer needs a separate package.
5. Freeze the public package set at 15 while packages share this monorepo.
   Add or split public packages only for a concrete independent consumer or
   after packages move to standalone repositories.

## Consequences

- The public package count is reduced from 17 to 15 without dropping protocol
  tests or runtime capabilities.
- Wire codecs and stateful controllers have a clearer dependency direction.
- External consumers can use `rivulet_turn.wire` without a separate package.
- Package policy, architecture documentation and release records must stay
  synchronized with concrete consumer needs.
