# ADR 0002: Pure Zig runtime

## Status

Accepted; crypto implementation policy clarified by ADR 0008.

## Context

Rivulet is intended to accumulate reusable Zig libraries across the full media
stack. Third-party native runtime dependencies would compromise portability,
auditability and the pure-Zig boundary.

## Decision

Rivulet runtime code must be pure Zig.

Forbidden runtime dependencies include any third-party C/C++ library,
prebuilt dynamic library, or vendored `.c`, `.cpp`, `.S` or assembly
implementation. Development and interoperability testing may use external
programs, but those tools must never become Rivulet runtime or build
dependencies.

## Consequences

- DTLS, SRTP, SCTP and SRT require Rivulet-owned implementations or pure-Zig dependencies.
- Base cryptographic primitives use `std.crypto`; see ADR 0008.
- The CI must reject forbidden dependency patterns.
