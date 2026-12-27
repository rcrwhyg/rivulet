# Changelog

All notable changes to `rivulet-sip` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone SIP/2.0 sans-I/O package for Phase 6.
- Bounded datagram and stream message parsing with compact-header
  canonicalization, folded header handling, body ownership and deterministic
  request/response rendering.
- SIP/SIPS URI validation, CSeq/Max-Forwards parsing and Via/tag parameter
  extraction.
- explicit GB/T 28181 10-digit numeric SIP domain compatibility in URI parsing.
- RFC 7616 Digest challenge/credential codecs, MD5 and SHA-256 (including
  `-sess` and `auth-int`), response verification and Authorization rendering.
- RFC 3261 INVITE and non-INVITE client/server transaction state machines with
  retransmission and cleanup timers plus transaction-layer non-2xx ACK
  construction.
