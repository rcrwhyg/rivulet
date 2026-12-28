# Changelog

All notable changes to `rivulet-rtp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction from the canonical Rivulet RTP core.
- RFC 3550 fixed header, CSRC, header extension and padding codec.
- Consolidated RFC 8285 header extensions/maps and RFC 4588 RTX helpers into
  the RTP package under ADR 0011.
- Consolidated the former `rivulet-rtcp` and `rivulet-rtp-analysis` capabilities
  into `rivulet-rtp` under ADR 0012: RTCP compound codecs, feedback, TWCC and
  stateful scheduling, bandwidth, keyframe and RTX-suppression controllers.
- Inline CSRC storage for the returned parsed packet value.
- Borrowed raw packet views and field spans for RTP packets and RTCP compounds.
- Strict and lenient RTP extension validation, preserving unknown extension
  profiles byte-for-byte.
- RFC 8285 extension iterator with padding, reserved-ID, zero-ID and truncation
  termination reasons; duplicate-ID validation.
- RFC 5761 RTP/RTCP multiplex classifier and payload-type exclusion helper.
- RTCP unknown packet-type preservation and raw re-encoding, plus `.any`,
  `.rfc3550_compound` and `.rfc5506_reduced_size` framing modes.
- Unknown RTCP feedback FMT preservation with raw header, FCI payload, common
  header span and FCI span.
- RFC 8888 CCFB codec (`rtcp.ccfb`, RTPFB FMT=11) with metric helpers, ATO
  conversion helpers, field spans and bounded report blocks.
- RFC 4588 `reconstruct` helper for rebuilding original RTP packets from
  decapsulated RTX payloads and caller-supplied stream association fields.
- Bounded RTP/RTCP session analysis in `rtp.analysis`: configurable sequence
  and timestamp unwrapping, arrival-skew discontinuity detection,
  loss/duplicate/reorder tracking, interarrival and jitter statistics,
  CSRC/SDES/SR/RR correlation, RTT/NTP conversion, cumulative-loss/fraction
  helpers, aggregate and detailed RTCP events, FIR/REMB target association,
  BYE slot recycling, explicit stream removal, bounded snapshots, and default
  RFC 3550 Appendix A.1 receiver admission (probation, `bad_seq` two-packet
  confirmation, rejected/probation event and counter separation) with an
  explicit `.permissive` mode.
- Time-aware bounded retransmission cache in `rtp.rtx_cache` with injected
  timestamps, expiry, replacement and count/byte limits.
- RFC 3550 RTCP interval calculation in `rtcp_schedule.computeIntervalUs` with
  caller-injected random bits and sender/receiver bandwidth split.
- Stateful `rtcp_schedule.Rfc3550Scheduler` with caller-injected `std.Random`,
  SR/RR selection, initial-report handling, EWMA RTCP size, timer and reverse
  reconsideration, plus a separate AVPF feedback timer.
- Era-aware NTP timestamp conversion returned by
  `NtpTimestamp.fromUnixNanoseconds` with explicit `toUnixNanoseconds(era)`.
- Exact-byte, malformed-input, outbound-validation and mutation tests.

### Changed

- RFC 5285 references were corrected to RFC 8285, which obsoletes RFC 5285.
- REMB and FMT=15 TWCC are explicitly identified as expired deployment drafts,
  not RFCs.

### Fixed

- RFC 4588 RTX now carries OSN plus the original RTP payload instead of a
  complete nested RTP packet, copies marker/CSRC/timestamp/header extension,
  and removes original RTP padding.
- NTP-to-Unix conversion no longer panics for pre-1970 or post-2036 wire
  second values; invalid/overflowing values return null with explicit era
  input.
- Arrival-time timestamp-skew detection skips legal sequence-reordered packets
  to avoid false discontinuity epochs and preserve normal jitter updates.
