# rivulet_turn

`rivulet-turn` is a standalone pure-Zig, sans-I/O TURN protocol package. It
depends only on the Zig standard library and the approved `rivulet-stun`
package. Protocol attributes live in `rivulet_turn.attributes`, stream framing
in `rivulet_turn.framing`, client control in `rivulet_turn.client`, and server
allocation policy in `rivulet_turn.server`; top-level re-exports preserve the
existing client API.

## Scope

- bounded TURN attribute and address-family codecs;
- channel-number, lifetime, requested-transport, even-port and reservation
  token helpers;
- XOR peer/relayed address codecs and ChannelData framing;
- self-delimiting TCP/TLS stream framing for STUN and padded ChannelData;
- address-error and ICMP error metadata codecs;
- long-term credential key derivation using `std.crypto`;
- sans-I/O `TurnClient` allocation, refresh, permission, ChannelBind, relayed
  data and error-response state transitions with explicit expiry tracking.
- sans-I/O `TurnServer` UDP/TCP allocation policy with credential challenges,
  permissions, channels, reservations, relayed data/ICMP, expiry and
  DONT-FRAGMENT policy.

The package owns no sockets, timers, retransmission adapters, CLI or event
loop. Server-side allocation policy is exposed as `rivulet_turn.server`; client
control is exposed as `rivulet_turn.client`. Parsed incoming payload slices
borrow the caller's datagram; `TurnClient` and `TurnServer` own bounded state
and must be released with `deinit`.

## Dependency status

`rivulet-turn` is at development version `0.0.0-dev`. Its development manifest
uses the canonical workspace sibling path `../rivulet-stun` and is accepted
only by the development dependency audit. The release audit rejects all
`.path` dependencies; before any formal release, `rivulet-stun` must be pinned
through an approved URL plus fixed hash. No tag or release is currently
created.

## API

```zig
const client = @import("rivulet_turn").client;

var turn_client = try client.TurnClient.init(allocator, .{
    .server = server_endpoint,
    .username = "user",
    .password = "pass",
});
defer turn_client.deinit();

const request = try turn_client.startAllocate(
    allocator,
    transaction_id,
    0,
);
defer allocator.free(request);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
