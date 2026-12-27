# Changelog

All notable changes to `rivulet-turn-server` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction of the TURN UDP server policy core.
- Approved `rivulet-stun` and `rivulet-turn` dependency isolation with canonical
  development workspace paths.
- Long-term credential challenge handling, single/dual allocations,
  permissions, channels, reservations, relayed data/ICMP routing and
  `DONT-FRAGMENT` policy coverage.
- Existing server workflow tests preserved under the package integration test
  target.
- Added transport-aware client allocation lookups, `handleClientDatagramFrom`,
  relay destination transport metadata and explicit TCP client cleanup.
