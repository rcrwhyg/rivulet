# rivulet_rtp_h264

`rivulet-rtp-h264` is a standalone pure-Zig, sans-I/O RFC 6184 H264 RTP
payload package. It depends only on the Zig standard library and the approved
`rivulet-rtp` packet codec.

## Scope

- structural H264 access-unit fragmentation into RTP payloads:
  Single NAL Unit packets and FU-A fragments;
- structural Annex B IDR keyframe classification (`isKeyframe`) without
  decoding NAL payloads;
- optional full RTP packetization with marker, sequence wrapping and keyframe
  classification;
- stateful depacketization of Single NAL Unit, STAP-A and FU-A payloads into
  canonical Annex B access units;
- bounded out-of-order RTP reassembly (256 packets / 512 KiB) with packet and
  timestamp continuity checks;
- explicit owned access-unit cleanup and malformed-input rejection.

The package is deliberately structural: it never decodes H264 slices or
performs SDP negotiation. It does not support STAP-B, MTAP or FU-B and owns no
media pipeline, RTP extensions, clocks, sockets or transport state. The
`WebRtcRtpTransport` adapter retains media publication, RTP extension metadata,
wallclock timing and transport-specific state.

## API

```zig
const h264 = @import("rivulet_rtp_h264");

var encoded = try h264.packetizeAccessUnit(allocator, annex_b, .{
    .payload_type = 96,
    .ssrc = 0x12345678,
    .timestamp = 90_000,
    .initial_sequence = 10,
    .maximum_payload = 1_200,
    .maximum_packets = 64,
});
defer encoded.deinit(allocator);
```

## Dependency status

`rivulet-rtp-h264` is at development version `0.0.0-dev`. Its manifest uses
the canonical workspace path `../rivulet-rtp`, accepted only by the
development dependency audit. The release audit rejects all `.path`
dependencies; a formal release requires an approved immutable URL plus fixed
Zig package hash. No tag or release exists.

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
