# Changelog

All notable changes to `rivulet-dtls` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction of the DTLS 1.2 protocol core:
  record framing, handshake bodies, Hello negotiation, P-256 ECDHE/ECDSA,
  key schedule, AEAD records, X.509 validation, keying-material exporter and
  handshake state machine.
- Initial package isolation with a std-only local error set.
- Consolidated the former `rivulet-dtls-srtp` keying contract into the
  `dtls_srtp` submodule under ADR 0011, with `rivulet-srtp` now a package
  dependency.
- Moved `Fingerprint` ownership into `rivulet-dtls` and removed the
  `rivulet-sdp` dependency under ADR 0012; SDP fingerprint conversion remains
  in the WebRTC adapter.
- All existing DTLS protocol tests preserved under the package test target.
