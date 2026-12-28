# rivulet_rtmp

`rivulet-rtmp` is a standalone pure-Zig, sans-I/O RTMP 1.0 protocol package.
It depends only on the Zig standard library.

## Scope

- classic C0/C1/C2 -> S0/S1/S2 server handshake state machine;
- bounded chunk stream decoding with message reassembly;
- bounded AMF0 value parsing and serialization;
- typed RTMP command envelopes and command-name classification;
- explicit owned-message cleanup and malformed-input rejection.

The package owns no sockets, event loop, timers or media pipeline. The RTMP
audio/video media demux bridge stays in Rivulet's `rivulet-protocols`
product adapter module because it converts RTMP messages into Rivulet media
packets and codec metadata.

## API

```zig
const rtmp = @import("rivulet_rtmp");

var handshake = rtmp.handshake.ServerHandshake.init(
    allocator,
    random,
    now_ns,
);
defer handshake.deinit();
```

## Version and licensing

This package is at development version `0.0.0-dev` and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
