# Changelog

All notable changes to `rivulet-ice` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction of the Rivulet ICE-lite binding core.
- Approved `rivulet-stun` dependency isolation and caller-owned Binding outcome
  cleanup.
- Authenticated Binding request validation, candidate-pair bounds, consent
  freshness, nomination switching and failed-pair reclamation.
- Exact protocol behavior tests plus truncation and deterministic mutation
  coverage.
