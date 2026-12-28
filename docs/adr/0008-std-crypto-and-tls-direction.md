# ADR 0008: `std.crypto` and TLS direction

## Status

Accepted; amended by ADR 0013.

## Context

Rivulet prefers the Zig standard library and the Zig ecosystem for
cryptographic primitives. Approved cross-platform C libraries are valid
supplements when the preferred options do not meet a concrete requirement,
subject to the license, static-link and security review rules in ADR 0013.
Shared protocol libraries still need an auditable base cryptographic provider
and an explicit position on TLS for TURN or future control-plane transports.

Zig 0.17.1 provides `std.crypto.tls.Client` but does not provide a TLS server.
The standard library may change across Zig releases, so an unverified or
half-implemented TLS server stack would create avoidable security and
maintenance risk.

## Decision

1. Cryptographic and TLS dependency selection follows this order:
   - Zig standard library (`std.crypto` and `std.crypto.tls` when suitable);
   - maintained, cross-platform Zig ecosystem libraries;
   - approved cross-platform C libraries when the earlier options do not meet
     the requirement.
   Third-party cryptographic libraries are not implicitly approved; each
   library requires an explicit `policy/deny.toml` record, license validation,
   cross-platform evidence and a non-empty `security_review_ref`.
2. `std.crypto` usage is bound to Zig 0.17.1. Any Zig upgrade must rerun
   protocol vectors, negative authentication tests, tamper tests and replay
   tests before the upgrade is accepted for shared packages. Approved
   third-party crypto/TLS libraries require the same regression evidence on
   every version upgrade.
3. Zig 0.17.1 has `std.crypto.tls.Client` only and no TLS server. Rivulet must
   not assume a future Zig release will provide a TLS server.
4. TLS server transport selection is deferred until a concrete feature needs a
   TLS server. At that point, Zig standard-library, Zig ecosystem and C
   candidates must be evaluated in that order against the cross-platform,
   license, static-link, auditability, maintenance and supply-chain rules in
   ADR 0013.
5. `std.crypto.tls.Client` is not automatically approved for production use.
   If needed, its protocol coverage, certificate validation, SNI, ALPN,
   stability and test evidence must be reviewed separately.
6. Work that does not require a TLS server may continue. A deferred TLS server
   dependency must remain explicit and must not be represented by a partial
   implementation.
7. A dependency that supplies cryptographic or TLS functionality, even as part
   of a broader library, must be categorized as `crypto_tls` in the deny
   policy and receive the security review required for that category.

## Consequences

- Protocol code prefers `std.crypto` directly or behind narrow Rivulet-owned
  interfaces; approved Zig-ecosystem or C crypto/TLS libraries may be used
  behind the same boundaries after explicit review.
- Zig upgrades become security-relevant changes with mandatory regression
  evidence.
- TURN-over-TLS server support remains blocked on an explicit TLS-server
  decision rather than an accidental dependency.
- TLS client work can be evaluated independently and cannot inherit production
  approval from this ADR.
