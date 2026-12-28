# Changelog

All notable changes to `rivulet-rtp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction from the canonical Rivulet RTP core.
- RFC 3550 fixed header, CSRC, header extension and padding codec.
- Consolidated RFC 5285 header extensions/maps and RFC 4588 RTX helpers into
  the RTP package under ADR 0011.
- Consolidated the former `rivulet-rtcp` and `rivulet-rtp-analysis` capabilities
  into `rivulet-rtp` under ADR 0012: RTCP compound codecs, feedback, TWCC and
  stateful scheduling, bandwidth, keyframe and RTX-suppression controllers.
- Inline CSRC storage for the returned parsed packet value.
- Exact-byte, malformed-input, outbound-validation and mutation tests.
