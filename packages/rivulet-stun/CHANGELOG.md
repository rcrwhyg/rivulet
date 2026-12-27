# Changelog

All notable changes to `rivulet-stun` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction from the canonical Rivulet STUN wire
  codec.
- Std-only `StunError` with protocol errors, `InvalidState` and allocator
  failure coverage.
- Bounded message parsing, attribute iteration, address/error/unknown-attribute
  codecs, HMAC-SHA1 message integrity and CRC32 fingerprints.
- Exact wire vectors, IPv4/IPv6 address coverage, builder lifecycle tests,
  malformed inputs, deterministic mutation and truncation coverage.
