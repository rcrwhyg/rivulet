# Changelog

All notable changes to `rivulet-dtls` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction of the DTLS 1.2 protocol core:
  record framing, handshake bodies, Hello negotiation, P-256 ECDHE/ECDSA,
  key schedule, AEAD records, X.509 validation, keying-material exporter and
  handshake state machine.
- Approved `rivulet-sdp` and `rivulet-dtls-srtp` dependency isolation with
  canonical development workspace paths and a std-only local error set.
- Consolidated the former `rivulet-dtls-srtp` keying contract into the
  `dtls_srtp` submodule under ADR 0011, with `rivulet-srtp` now a package
  dependency.
- All existing DTLS protocol tests preserved under the package test target.
