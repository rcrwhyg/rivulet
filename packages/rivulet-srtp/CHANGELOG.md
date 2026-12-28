# Changelog

All notable changes to `rivulet-srtp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction of the SRTP and SRTCP AES-GCM
  transforms.
- Approved `rivulet-rtp` dependency isolation with canonical development
  workspace path after ADR 0012 consolidated RTCP into `rivulet-rtp`.
- RFC 7714 golden vectors, replay-window, padding, tamper, ROC unwrapping and
  key-zeroization coverage.
- Corrected the AES-GCM SRTCP wire order to place the authentication tag
  immediately before the final ESRTCP word and added official RFC 7714
  AES-128-GCM and AES-256-GCM encrypted vector checks.
