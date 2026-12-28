# Changelog

All notable changes to `rivulet-rtsp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone extraction of RTSP request/response codecs, transport
  negotiation and interleaved RTP-over-TCP framing/routing.
- Consolidated the former `rivulet-rtsp-session` state machine into the
  `session` submodule under ADR 0011.
- Canonical development dependencies on `rivulet-rtp` and `rivulet-sdp`.
- Existing RTSP wire tests preserved with a package boundary smoke test.
