# rivulet_rtp

`rivulet-rtp` is a standalone pure-Zig, sans-I/O RTP packet codec derived from
the Rivulet Real-time Transport Protocol implementation.

## Scope

- RFC 3550 RTP fixed header fields;
- CSRC list parsing and encoding;
- RFC 3550 header extension profile, word count and extension bytes;
- RFC 5285 one-byte and two-byte RTP header extensions and extension maps;
- RFC 4588 RTX encapsulation and decapsulation helpers;
- RTP padding validation and opaque payload slicing;
- borrowed payload/extension slices with no socket, timer or event-loop state.

The package does not implement RTCP, SRTP, payload codecs or network I/O.
Header extensions and RTX helpers are exposed through `rtp.header_extensions`,
`rtp.extension_map` and `rtp.rtx`. The caller owns wire buffers and keeps the
input datagram alive while using borrowed payload and extension slices.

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
