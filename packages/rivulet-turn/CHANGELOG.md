# Changelog

All notable changes to `rivulet-turn` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction of the TURN protocol helpers and
  sans-I/O client control core.
- Approved `rivulet-stun` dependency isolation and bounded allocation,
  permission, channel and transaction ownership.
- Attribute, ChannelData, ICMP, address-error and long-term credential codecs.
- Existing TURN codec and client workflow tests preserved under the package
  integration test target.
- Added bounded TCP/TLS-over-TCP framing header parsing that distinguishes
  STUN messages from four-byte-aligned ChannelData frames.
- Split the package internals into `errors`, `wire` and `client` submodules
  while preserving top-level re-exports for compatibility.
