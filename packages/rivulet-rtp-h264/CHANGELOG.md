# Changelog

All notable changes to `rivulet-rtp-h264` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone extraction of RFC 6184 H264 RTP Single NAL Unit, STAP-A,
  FU-A, bounded reorder and access-unit reassembly primitives.
- Canonical development dependency on the approved `rivulet-rtp` package.
- Existing WebRTC H264 transport tests retained while the pure core gains
  independent package tests.
- Structural `isKeyframe` classification for Annex B H264 access units.
