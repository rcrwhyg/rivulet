# rivulet_turn_server

`rivulet-turn-server` is a standalone pure-Zig, sans-I/O TURN UDP allocation
policy core for UDP and TCP/TLS client transports. It depends only on the Zig
standard library and the approved
`rivulet-stun` and `rivulet-turn` packages.

## Scope

- long-term credential challenges and authenticated request validation;
- IPv4/IPv6 single and dual allocation, quotas, refresh, delete and expiry;
- permission and channel lifecycle with bounded per-allocation tables;
- `Send`/`Data` indications and `ChannelData` relay routing;
- protected ICMP error relay metadata for peer and client paths;
- `EVEN-PORT`/`RESERVATION-TOKEN` bounded reservation handling;
- configurable `DONT-FRAGMENT` capability policy and explicit unknown-required
  attribute responses.
- client transport identity (`udp`/`tcp`) in allocations and `RelayToClient`
  outcomes, allowing one server instance to isolate UDP and TCP 5-tuples that
  share an IP address and port.

This package does not own sockets, relay port binding, UDP dispatch, event
loops, timers, CLI/configuration, registry lifecycle or Prometheus metrics;
those stay in product adapters. `TurnServer` owns allocation, permission,
channel and reservation storage and zeroes reservation key material during
`deinit`. `ClientOutcome.deinit` and `PeerOutcome.deinit` release response or
relay wires; `RelayToPeer.payload` borrows the caller's datagram.

## Dependency status

`rivulet-turn-server` is at development version `0.0.0-dev`. Its development
manifest uses canonical workspace sibling paths `../rivulet-stun` and
`../rivulet-turn`, accepted only by the development dependency audit. The
release audit rejects all `.path` dependencies; before any formal release,
both dependencies must be pinned through approved immutable URL plus fixed Zig
package hash entries. No tag or release is currently created.

## API

```zig
const server_mod = @import("rivulet_turn_server");

var server = try server_mod.TurnServer.init(allocator, config);
defer server.deinit();

var outcome = try server.handleClientDatagram(
    request_wire,
    client_endpoint,
    now_us,
);
defer outcome.deinit(allocator);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
