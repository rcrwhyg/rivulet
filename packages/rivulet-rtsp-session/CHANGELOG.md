# Changelog

All notable changes to `rivulet-rtsp-session` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone extraction of the sans-I/O RTSP session state machine,
  SDP rendering and transport/router integration.
- Canonical development dependencies on the approved `rivulet-sdp` and
  `rivulet-rtsp` packages.
- Existing session transition tests preserved with a package boundary smoke
  test.
