# Changelog

All notable changes to `rivulet-rtp-analysis` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone extraction of RTP/RTCP feedback, RTP header extensions,
  TWCC bandwidth analysis, RTCP scheduling, keyframe request suppression and
  RFC 4588 RTX protocol helpers.
- Canonical development dependency on the approved `rivulet-rtp` package.
- Existing protocol tests preserved as package tests with a boundary smoke
  test.
