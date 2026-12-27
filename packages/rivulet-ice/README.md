# rivulet_ice

`rivulet-ice` is a standalone pure-Zig, sans-I/O server-side ICE-lite binding
state machine. It depends only on the Zig standard library and the approved
`rivulet-stun` wire package.

## Scope

- bounded candidate-pair tracking and transaction replay protection;
- authenticated STUN Binding request validation over `rivulet-stun`;
- SHA-256 fingerprint and HMAC-SHA1 message-integrity enforcement;
- RFC 7675-style nominated-pair consent freshness and expiry;
- single-active-pair nomination switching and failed-pair reclamation;
- `487` role-conflict and `420` unknown comprehension-required responses;
- explicit owned response buffers and caller-owned allocator/session cleanup.

This package is not a full ICE agent. It owns no sockets, UDP dispatch, event
loops, timers, configuration, registry, control API, DTLS, SDP or media
pipelines. The caller supplies the observed source endpoint and timestamps,
owns network I/O, and calls `IceLiteSession.deinit`.

## Dependency status

`rivulet-ice` is at development version `0.0.0-dev`. Its development manifest
uses the canonical workspace sibling path `../rivulet-stun` and is accepted
only by the development dependency audit. The release audit rejects all
`.path` dependencies; before any formal `rivulet-ice` release, `rivulet-stun`
must be pinned through an approved immutable URL plus fixed Zig package hash.
No tag or release is currently created.

## API

```zig
const ice = @import("rivulet_ice");

var session = try ice.IceLiteSession.init(allocator, .{
    .local_ufrag = "local",
    .local_password = "ice-password",
});
defer session.deinit();

var outcome = try session.handleBindingRequestAt(
    request_wire,
    source_endpoint,
    now_us,
);
defer outcome.deinit(allocator);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
