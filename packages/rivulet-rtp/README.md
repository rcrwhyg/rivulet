# rivulet_rtp

`rivulet-rtp` is a standalone pure-Zig, sans-I/O RTP/RTCP media transport
package derived from the Rivulet Real-time Transport Protocol implementation.

## Scope

- RFC 3550 RTP fixed header, CSRC list, padding and header-extension framing,
  with borrowed raw views and field offsets;
- explicit RTP extension validation: default strict mode checks known RFC 8285
  profiles for duplicate IDs and truncation, lenient mode preserves extension
  bytes opaquely, and unknown profiles remain byte-exact in both modes; base
  RTP header, length and padding-count checks are always enforced;
- RFC 8285 one-byte and two-byte RTP header extensions (RFC 8285 obsoletes
  RFC 5285), an iterator with observable termination reasons, duplicate and
  truncation validation, and extension maps;
- RFC 5761 RTP/RTCP multiplex classification and payload-type 64-95 exclusion
  helpers, separate from packet parsing;
- RFC 3550 RTCP compound SR/RR/SDES/BYE/APP parsing and encoding, per-packet
  spans and raw slices, unknown packet-type preservation, raw re-encoding, and
  explicit framing modes (`.any`, `.rfc3550_compound`,
  `.rfc5506_reduced_size`);
- RFC 4585 Generic NACK and PLI, RFC 5104 FIR, the expired
  `draft-alvestrand-rmcat-remb` REMB format, and the expired
  `draft-holmer-rmcat-transport-wide-cc-extensions-01` TWCC format;
- RFC 8888 Congestion Control Feedback (CCFB, RTPFB FMT=11) in `rtcp.ccfb`;
- unknown feedback FMT preservation with raw header, common-header/FCI spans,
  sender, media and payload views;
- RFC 4588 RTX encapsulation and decapsulation: the RTX payload is OSN followed
  by the original RTP payload, while marker, CSRC, timestamp and RTP header
  extension are copied and original padding is removed;
- RTP/RTCP session analysis in `rtp.analysis`: configurable sequence/timestamp
  unwrapping across wrap, gaps, reordering and discontinuities; arrival-skew
  discontinuity detection; per-SSRC intervals, jitter, loss and payload/wire
  counters; CSRC membership; SDES CNAME, SR/RR correlation, RTT/NTP conversion
  and loss-field helpers; aggregate and detailed RTCP events; and bounded
  snapshots;
- default RFC 3550 Appendix A.1 receiver admission in `rtp.analysis`:
  probation (`min_sequential`), `bad_seq` confirmation by two consecutive
  packets, explicit probation/rejected events and counters, plus an opt-in
  `.permissive` analysis mode;
- bounded, time-aware retransmission cache in `rtp.rtx_cache` with owned packet
  copies, expiry and count/byte limits, without owning a media queue;
- RFC 3550 RTCP interval calculation in `rtcp_schedule.computeIntervalUs` and
  the stateful `rtcp_schedule.Rfc3550Scheduler`, with caller-injected
  `std.Random`, timer/reverse reconsideration, dynamic RTCP size averaging,
  initial-report handling and a separate AVPF feedback timer;
- stateful RTCP scheduling, bandwidth control, keyframe request throttling and
  bounded RTX suppression controllers;
- RTP padding validation and opaque payload slicing without sockets, timers or
  event-loop state.

The package does not implement SRTP, payload codecs or network I/O. RTCP is
exposed through `rtp.rtcp`, including `rtcp.feedback`, `rtcp.twcc`,
`rtcp.ccfb` and the framing options of `parseCompoundWithOptions`. Header
extensions and RTX helpers are exposed through `rtp.header_extensions`,
`rtp.extension_map`, `rtp.rtx` and `rtp.rtx_cache`. Session analysis lives in
`rtp.analysis`; stateful controllers live in `rtp.bandwidth`,
`rtp.rtcp_schedule`, `rtp.keyframe` and `rtp.rtx_suppression`.

REMB and the FMT=15 TWCC format are deployment drafts, not RFCs. The
standardized congestion-control feedback codec is RFC 8888 CCFB and lives in
`rtcp.ccfb`; `rtcp.twcc` remains available for existing FMT=15 deployments.

`rtcp.ParseOptions.framing = .rfc3550_compound` requires at least two packets,
an initial SR or RR, and an SDES packet containing CNAME. The
`.rfc5506_reduced_size` mode accepts a single RTCP packet; callers must ensure
the session uses AVPF/SAVPF Early or Immediate Feedback and has already sent at
least one compound RTCP packet, as required by RFC 5506.

## API

```zig
const rtp = @import("rivulet_rtp");

const wire = try rtp.encode(allocator, .{
    .marker = true,
    .payload_type = 96,
    .sequence = 42,
    .timestamp = 90_000,
    .ssrc = 0x12345678,
    .payload = "payload",
});
defer allocator.free(wire);

const packet = try rtp.parse(wire);
_ = packet.csrcValues();
_ = packet.offsets.payload;
_ = try rtp.classifyMultiplexedPacket(wire);

const rtcp_wire = try rtp.rtcp.encodeCompound(allocator, &.{
    .{ .receiver_report = .{
        .sender_ssrc = 1,
        .reports = &.{},
    } },
    .{ .source_description = .{
        .source_ssrc = 1,
        .chunks = &.{.{
            .source_ssrc = 1,
            .items = &.{.{ .type = 1, .text = "cname" }},
        }},
    } },
});
defer allocator.free(rtcp_wire);

var compound = try rtp.rtcp.parseCompoundWithOptions(
    allocator,
    rtcp_wire,
    .{ .framing = .rfc3550_compound },
);
defer compound.deinit(allocator);
_ = compound.packetBytes(0);

var analyzer = rtp.analysis.SessionAnalyzer.init();
const event = try analyzer.observeRtp(&packet, .{
    .monotonic_us = 1_000_000,
    .clock_rate = 90_000,
});
_ = event.kind;
_ = analyzer.sessionSnapshot();

var details: [8]rtp.analysis.RtcpDetailEvent = undefined;
const detail_result = analyzer.observeRtcpDetailed(
    &compound,
    .{ .monotonic_us = 1_001_000, .unix_ns = 1_700_000_000_000_000_000 },
    details[0..],
);
_ = detail_result.overflow;

var cache = try rtp.rtx_cache.Cache.init(allocator, .{});
defer cache.deinit();
try cache.put(packet.ssrc, packet.sequence, wire, 1_000_000);
```

`Packet` stores up to 15 parsed CSRC values inline, so the returned value does
not retain a pointer to stack-local parser state. Input slices remain borrowed:
`Packet.raw`, extension bytes, RTCP payload/text slices, feedback header raw
slices and spans, and CCFB packet bytes are valid only while the caller keeps
the input datagram alive. `parseCompound` and `parseCompoundWithOptions`
allocate packet and span lists that the caller releases with
`Compound.deinit`;
`rtcp.ccfb.parse` allocates block and metric arrays released with
`ccfb.Packet.deinit`.

`SessionAnalyzer` is allocation-free and bounded to 32 SSRC/CSRC entries, a
64-byte inline CNAME, and a 128-slot sequence reorder window. Configure it
with `SessionAnalyzer.initWithConfig(SessionConfig)`; `reset` preserves the
configuration. Timestamp deltas are cross-checked against injected arrival
time with a default 2-second skew tolerance. Sequence and timestamp epoch
fields reset on discontinuity while lifetime counters are preserved.

`SequenceUnwrapper` defaults to `.rfc3550` admission. A new SSRC must pass
`min_sequential` consecutive packets (default 2) before admission; a large
sequence jump is stored as `bad_seq` and rejected until the next consecutive
packet confirms a new epoch. `.permissive` restores immediate analysis-only
epoch resynchronization. Probation and rejected-jump packets are returned as
`RtpEvent`s with `admitted = false`; they count in raw `observed_packets` and
rejection counters, but do not update arrival intervals, jitter, timestamp
state, payload/wire byte totals, or CSRC/media statistics. `SequenceSnapshot`
exposes `admitted`, probation/`bad_seq` state, and admitted/rejected,
probation and unconfirmed-jump counters. Admitted duplicates and reordered
packets count as admitted while unique-packet accounting remains epoch-based.
Arrival-time timestamp-skew detection skips duplicates and legal sequence
reordered packets so delayed reordering does not reset the timestamp epoch.

`observeRtp` returns per-packet RTP events. `observeRtcp` returns per-compound
aggregate counts, while `observeRtcpDetailed` writes per-packet, report-block,
SDES-chunk, BYE-source, feedback and feedback-target events into a caller
buffer. `RtcpDetailResult.total` counts all generated events, `written` is
bounded by the buffer length, and `overflow` reports whether events were
dropped from the buffer; the aggregate is still updated completely. FIR FCI
targets and REMB SSRC lists are recorded in the stream table and contribute to
`feedback_targets`. CNAME values longer than 64 bytes are truncated with
`cname_truncated` set. When the 32-entry table is full, BYE-marked entries are
reused; if no BYE-marked entry exists, new streams are rejected with
`table_full` and counted in `table_full_drops`. `removeStream` frees a slot
explicitly. `bye_seen` is a slot-reuse marker rather than a timed retirement
policy: there is no wall-clock expiry, and same-SSRC traffic after BYE keeps
its accumulated sequence, timestamp and CNAME state plus the `bye_seen` flag.
Callers that know an SSRC is a new incarnation should call
`removeStream(ssrc)` before observing it. `RtpEvent.stream_index` is a current
table-slot hint; slots may be recycled after BYE, so replay should retain the
SSRC as well. Events and snapshots are returned by value and retain no
parser-owned slices. FMT=15 TWCC feedback is represented by the generic
feedback and target events (`FeedbackKind.unknown`); typed TWCC parsing
remains in `rtp.rtcp.twcc`.

`rtx_cache.Cache` owns copied packet bytes and must be released with `deinit`;
callers bound entry count, bytes, packet size and age explicitly. `get`
returns a borrowed slice valid until the next mutating cache operation or
`deinit`. `computeIntervalUs` is deterministic for a given input and injected
`u32` random value. The `rtcp_schedule.Scheduler` remains a fixed-cadence
deadline helper, unchanged by the RFC 3550 mode.

`rtcp_schedule.Rfc3550Scheduler` implements the RFC 3550 section 6.3 and
Appendix A.7 randomized report timer. It tracks members/senders/`we_sent`,
initial-report state, EWMA RTCP size, timer reconsideration, and reverse
reconsideration on membership decreases; `poll` emits SR for senders and RR
for receivers. The AVPF feedback deadline is separate and never consumes
report random bits. Use `noteRtcpPacketSize` for received RTCP and sent
feedback packets; regular report sizes are supplied to `poll`. BYE backoff and
membership-timeout tables remain outside this scheduler.

`NtpTimestamp.fromUnixNanoseconds` returns an `NtpEraTimestamp` carrying the
32-bit wire timestamp and the explicit NTP era.
`NtpTimestamp.toUnixNanoseconds(era)` returns `?u64`, returning null before
the Unix epoch or when the result overflows the Unix nanosecond range. RTCP SR
carries only seconds/fraction, so callers supply the era when reconstructing
Unix time from wire values.

`RtcpArrival.unix_ns` is optional: leaving it null keeps RTCP correlation
working but produces no RTT samples.

RFC 4588 does not carry the original payload type or SSRC. `rtx.reconstruct`
therefore requires both values from the receiver's stream association. The
encoder bounds retransmission packets to 1500 bytes; CCFB limits each SSRC
block to 16,384 packet metrics and each RTCP packet to the 16-bit length-field
limit; TWCC limits status entries and packet size; Generic NACK expansion is
bounded to 4,096 packet IDs. Malformed, truncated and oversized inputs return
errors instead of panicking.

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
