# Changelog

All notable changes to `rivulet-rtcp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction from the canonical Rivulet RTCP core.
- Compound SR/RR/SDES/BYE/APP codec and owned-result cleanup.
- Consolidated RTCP feedback and TWCC wire codecs into this package under
  ADR 0011.
- RFC 3550 exact-byte, malformed-input, outbound-validation and mutation tests.
