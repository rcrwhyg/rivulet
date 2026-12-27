# rivulet_rtcp

`rivulet-rtcp` is a standalone pure-Zig, sans-I/O RTCP compound packet codec
derived from the Rivulet Real-time Transport Control Protocol implementation.

## Scope

- RFC 3550 compound RTCP iteration and encoding;
- Sender Report, Receiver Report and report-block codecs;
- Source Description chunks and SDES items;
- BYE source list and reason text;
- Application-defined RTCP packets;
- strict length, count and 32-bit alignment validation with owned result
  cleanup.

The package does not own sockets, timers or SRTP/SRTCP protection. WebRTC
feedback packet bodies such as NACK, PLI, REMB and FIR remain separate protocol
modules. Parsed text and payload slices borrow the input datagram; the caller
must keep that datagram alive while using them.

## API

```zig
const rtcp = @import("rivulet_rtcp");

const wire = try rtcp.encodeCompound(allocator, &.{
    .{ .bye = .{ .sources = &.{0x12345678}, .reason = "done" } },
});
defer allocator.free(wire);

var compound = try rtcp.parseCompound(allocator, wire);
defer compound.deinit(allocator);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
