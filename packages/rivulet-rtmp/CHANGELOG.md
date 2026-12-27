# Changelog

All notable changes to `rivulet-rtmp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone extraction of the RTMP classic handshake, chunk decoder,
  AMF0 codec, command envelope and error contract.
- Existing RTMP protocol tests preserved as package tests with a package
  boundary smoke test.
- Product-side RTMP media demux remains in `rivulet-protocols`.
