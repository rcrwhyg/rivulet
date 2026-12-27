# ADR 0008: `std.crypto` and TLS direction

## Status

Accepted

## Context

Rivulet's pure-Zig runtime policy forbids third-party native crypto
dependencies. Shared protocol libraries need one auditable base cryptographic
provider and an explicit position on TLS for TURN or future control-plane
transports.

Zig 0.17.1 provides `std.crypto.tls.Client` but does not provide a TLS server.
The standard library may change across Zig releases, so an unverified or
half-implemented TLS server stack would create avoidable security and
maintenance risk.

## Decision

1. `std.crypto` is the sole approved base cryptographic primitive provider for
   Rivulet shared libraries. Third-party cryptographic libraries are not
   approved.
2. `std.crypto` usage is bound to Zig 0.17.1. Any Zig upgrade must rerun
   protocol vectors, negative authentication tests, tamper tests and replay
   tests before the upgrade is accepted for shared packages.
3. Zig 0.17.1 has `std.crypto.tls.Client` only and no TLS server. Rivulet must
   not assume a future Zig release will provide a TLS server.
4. TLS server transport selection is deferred until a concrete feature needs a
   TLS server. At that point, community and ecosystem options must be
   evaluated against the pure-Zig, auditability, maintenance and
   supply-chain rules.
5. `std.crypto.tls.Client` is not automatically approved for production use.
   If needed, its protocol coverage, certificate validation, SNI, ALPN,
   stability and test evidence must be reviewed separately.
6. Work that does not require a TLS server may continue. A deferred TLS server
   dependency must remain explicit and must not be represented by a partial
   implementation.

## Consequences

- Protocol code may use `std.crypto` primitives directly or behind narrow
  Rivulet-owned interfaces without adding a crypto dependency.
- Zig upgrades become security-relevant changes with mandatory regression
  evidence.
- TURN-over-TLS server support remains blocked on an explicit TLS-server
  decision rather than an accidental dependency.
- TLS client work can be evaluated independently and cannot inherit production
  approval from this ADR.
