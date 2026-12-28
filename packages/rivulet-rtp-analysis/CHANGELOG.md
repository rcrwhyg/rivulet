# Changelog

All notable changes to `rivulet-rtp-analysis` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone extraction of RTCP scheduling, bandwidth control,
  keyframe request suppression and RTX suppression controllers.
- Consolidated wire-level feedback, header extensions, TWCC and RTX codecs into
  `rivulet-rtcp` and `rivulet-rtp` under ADR 0011; this package now depends on
  `rivulet-rtcp` for RTCP feedback/TWCC summaries.
- Existing controller tests preserved as package tests with a boundary smoke
  test.
