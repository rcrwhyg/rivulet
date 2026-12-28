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
- stateful RTCP scheduling, bandwidth control, keyframe request throttling and
  bounded RTX suppression controllers;
- RTP padding validation and opaque payload slicing without sockets, timers or
  event-loop state.

The package does not implement SRTP, payload codecs or network I/O. RTCP is
exposed through `rtp.rtcp`, including `rtcp.feedback`, `rtcp.twcc`,
`rtcp.ccfb` and the framing options of `parseCompoundWithOptions`. Header
extensions and RTX helpers are exposed through `rtp.header_extensions`,
`rtp.extension_map` and `rtp.rtx`; stateful controllers live in
`rtp.bandwidth`, `rtp.rtcp_schedule`, `rtp.keyframe` and
`rtp.rtx_suppression`.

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
