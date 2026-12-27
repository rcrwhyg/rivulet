# rivulet_srt

`rivulet-srt` is a standalone pure-Zig, sans-I/O SRT protocol package. It
depends only on the Zig standard library.

## Scope

- bounded SRT data and control packet wire codecs with sequence wrapping;
- caller/listener/rendezvous handshakes, cookies, stream-id and KMREQ/KMRSP
  extensions;
- HSREQ/HSRSP advertises the SRT 1.5 library version (`0x00010500`), not the
  handshake protocol version; listener SYN-cookie validation binds the observed
  UDP source and does not require the CIF peer address to equal the caller
  address, matching libsrt cross-host behavior;
- listener HSRSP and rejection handshakes advertise the listener's configured
  initial sequence number; callers retain the peer ISN for receive-window
  initialization, matching libsrt 1.5.x interoperability;
- AES-128/AES-256 AES-CTR payload encryption with PBKDF2-HMAC-SHA1 key
  derivation, RFC 3394 key wrap and SECDIST per-direction keys, with
  libsrt-compatible shared-key handling when a peer does not advertise
  `SECDIST`;
- ACK/ACKACK/NAK codecs and bounded sender/receiver flow state;
- TSBPD reordering, timestamp wrapping, delivery and gap abandonment;
- RTT estimation, AIMD congestion/pacing and adaptive ACK frequency.

The package owns no sockets, timers, event loop, media pipeline, registry or
product configuration. Rivulet's `rivulet/{tenant}/{namespace}/{stream_id}`
query-string mapping stays in the `libs/crypto-transport` compatibility layer
because it binds protocol identifiers to `rivulet-media` stream keys. The
media-session adapter likewise remains in Rivulet until a pure sans-I/O
session contract is separated for `rivulet-srt-session`.

AES-192 is rejected because Zig 0.17.1 does not expose an AES-192 primitive.
AES-GCM KM messages are rejected until authenticated retransmission handling is
implemented for SRT data packets; AES-CTR is the supported encrypted payload
mode.

## API

```zig
const srt = @import("rivulet_srt");

const wire = try srt.wire.encodeData(allocator, .{
    .sequence = 1,
    .position = .single,
    .ordered = true,
    .retransmitted = false,
    .encryption = .none,
    .message_number = 1,
    .timestamp_microseconds = 0,
    .destination_socket_id = 1,
    .payload = "media",
});
defer allocator.free(wire);
```

## Version and licensing

This package is at development version `0.0.0-dev` and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
