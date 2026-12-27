# rivulet_stun

`rivulet-stun` is a standalone pure-Zig, sans-I/O STUN wire codec extracted
from Rivulet's WebRTC transport core.

## Scope

- bounded RFC 5389/8489 STUN message parsing and encoding;
- message type class/method encoding and decoding;
- padded attribute iteration, lookup and counting;
- IPv4 and IPv6 `MAPPED-ADDRESS` and `XOR-MAPPED-ADDRESS` codecs;
- `ERROR-CODE` and `UNKNOWN-ATTRIBUTES` codecs;
- CRC32 `FINGERPRINT` and HMAC-SHA1 `MESSAGE-INTEGRITY` generation and
  validation;
- bounded builder lifecycle and explicit malformed/truncated input handling.

The package owns no sockets, timers, retransmissions, transactions, ICE state,
TURN allocation policy, configuration, metrics or transport adapters. Parsed
messages and attribute values borrow the input datagram; callers must keep the
input alive while using them. `Builder.finish` transfers ownership of the wire
buffer to the caller.

## API

```zig
const stun = @import("rivulet_stun");

var builder = try stun.Builder.init(
    allocator,
    .request,
    .binding,
    transaction_id,
);
defer builder.deinit();
try builder.addText(stun.attribute_username, "local:remote");
try builder.addMessageIntegrity(password);
try builder.addFingerprint();
const wire = try builder.finish();
defer allocator.free(wire);

const message = try stun.parseExact(wire);
try message.validateMessageIntegrity(password);
try message.validateFingerprint();
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
