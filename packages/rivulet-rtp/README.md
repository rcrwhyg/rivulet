# rivulet_rtp

`rivulet-rtp` is a standalone pure-Zig, sans-I/O RTP/RTCP media transport
package derived from the Rivulet Real-time Transport Protocol implementation.

## Scope

- RFC 3550 RTP fixed header fields;
- CSRC list parsing and encoding;
- RFC 3550 header extension profile, word count and extension bytes;
- RFC 3550 RTCP compound SR/RR/SDES/BYE/APP parsing and encoding;
- RFC 4585/5104 RTCP feedback and TWCC codecs in `rtcp.feedback` and `rtcp.twcc`;
- RFC 5285 one-byte and two-byte RTP header extensions and extension maps;
- RFC 4588 RTX encapsulation and decapsulation helpers;
- stateful RTCP scheduling, bandwidth control, keyframe request throttling and
  bounded RTX suppression controllers;
- RTP padding validation and opaque payload slicing;
- borrowed payload/extension slices with no socket, timer or event-loop state.

The package does not implement SRTP, payload codecs or network I/O. RTCP is
exposed through `rtp.rtcp`, including `rtcp.feedback` and `rtcp.twcc`; header
extensions and RTX helpers are exposed through `rtp.header_extensions`,
`rtp.extension_map` and `rtp.rtx`; stateful controllers live in `rtp.bandwidth`,
`rtp.rtcp_schedule`, `rtp.keyframe` and `rtp.rtx_suppression`. The caller owns
encoded buffers and keeps input datagrams alive while using borrowed slices.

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
```

`Packet` stores up to 15 parsed CSRC values inline, so the returned value does
not retain a pointer to stack-local parser state.

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
