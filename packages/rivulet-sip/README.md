# rivulet_sip

`rivulet-sip` is a standalone pure-Zig, sans-I/O SIP/2.0 core. It depends only
on the Zig standard library and provides bounded wire parsing, Digest
authentication and transaction state machines for Rivulet Phase 6.

## Scope

- RFC 3261 request/response parsing and deterministic rendering for datagram
  and stream framing, including compact headers and folded header values;
- bounded URI, CSeq, Max-Forwards and Via-branch validation;
- explicit GB/T 28181 compatibility for 10-digit numeric SIP domain identifiers
  while keeping RFC hostname rules otherwise unchanged;
- REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS and MESSAGE primitives, with
  extension methods accepted as tokens;
- RFC 7616 Digest authentication with MD5, MD5-sess, SHA-256 and SHA-256-sess,
  `qop=auth` and `qop=auth-int`, 401 `WWW-Authenticate` and 407
  `Proxy-Authenticate` flows; Basic authentication is rejected;
- sans-I/O INVITE and non-INVITE client/server transactions implementing
  RFC 3261 Timers A/B/D/E/F/G/H/I/J/K and non-2xx ACK matching;
- transactional ACK rendering for 3xx-6xx INVITE responses.

All message fields are copied into owned storage, so callers may release the
input buffer immediately after parsing. Parsed messages own their start-line
fields, headers and body; `deinit` releases all allocations.

## Out of scope

The package owns no sockets, timers, DNS/SRV resolution, TLS transport,
registrar storage or dialog routing policy. RFC 7616 SHA-512/256, RFC 5987
`username*`, 2xx ACK route-set construction, proxy routing, GB28181 XML/media
profiles and ONVIF are deferred. SIP message bodies are opaque bytes; SDP and
media negotiation remain in their dedicated packages.

## Example

```zig
const sip = @import("rivulet_sip");

var challenge = try sip.digest.parseChallenge(allocator, header_value);
defer challenge.deinit();

const authorization = try sip.digest.renderAuthorization(
    allocator,
    &challenge.challenge,
    .{
        .username = "alice",
        .password = "secret",
        .method = "REGISTER",
        .uri = "sip:registrar.example.com",
        .cnonce = "client-nonce",
    },
);
defer allocator.free(authorization);
```

## Version and licensing

This package is at development version `0.0.0-dev` and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`. Cryptographic operations use `std.crypto` only, in
accordance with ADR 0008.
