# Changelog

All notable changes to `rivulet-dtls-srtp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction of the DTLS-SRTP keying contract and
  RFC 7714 AES-CM key derivation helpers.
- Approved `rivulet-sdp` and `rivulet-srtp` dependency isolation with canonical
  development workspace paths.
- Fingerprint verification, directional client/server session-key derivation
  and RFC 7714 golden packet coverage.
- Updated derived SRTCP golden coverage to the corrected RFC 7714 tag-before-
  ESRTCP wire order.
