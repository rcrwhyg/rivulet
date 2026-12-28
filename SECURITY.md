# Security policy

## Supported versions

Rivulet shared packages remain in the `0.x.y` line. Security fixes target the
current `main` branch and the latest supported `0.x` release line. There is no
promise of `1.0.0` or long-term backports for older `0.x` releases.

## Reporting

Open a private security advisory or contact the maintainer through GitHub.  
Please include:

- affected component;
- reproduction steps or packet capture;
- impact assessment;
- Zig and OS versions;
- whether authentication or policy was enabled.

## Scope

Security-sensitive areas include:

- authentication and authorization;
- ingress parsing;
- egress generation;
- DTLS/TLS/SRTP;
- `std.crypto`, approved crypto/TLS dependencies and Zig toolchain upgrades;
- license, provenance and supply-chain checks for external dependencies;
- buffer ownership and lifecycle;
- path traversal and file recording;
- webhook/API trust boundaries.

## Cryptography and TLS

- Prefer `std.crypto` and the Zig standard library first, then maintained
  Zig ecosystem libraries, then approved cross-platform C libraries when the
  preferred options do not meet the requirement.
- Third-party crypto/TLS libraries are allowed as candidates under ADR 0013,
  but each library requires explicit per-library approval, license and
  provenance checks, cross-platform evidence and a security review reference.
- Crypto/TLS dependencies must be recorded in `policy/deny.toml` with
  `category = "crypto_tls"`, pinned URL plus fixed hash and static linkage
  preferred.
- Zig 0.17.1 has `std.crypto.tls.Client` but no TLS server. TLS server support
  remains explicitly deferred; a Zig or C TLS server option is not approved
  before a concrete requirement and the security review in ADR 0008/0013.
- `std.crypto.tls.Client` is not automatically production-approved. Review
  protocol coverage, certificate validation, ALPN/SNI, stability and tests
  before enabling it in a release feature.
- Zig upgrades and approved crypto/TLS library upgrades must rerun protocol
  vectors, negative authentication tests, tamper tests and replay tests.
- SRT encryption currently supports AES-128/AES-256 AES-CTR using
  PBKDF2-HMAC-SHA1 (2048 iterations), RFC 3394 key wrap and `SECDIST`
  per-direction keys. SRT AES-CTR has no authentication tag; AES-192 and
  AES-GCM are rejected rather than silently downgraded.
- TURN-over-TLS remains blocked on the deferred TLS server transport decision;
  plain TURN-over-TCP does not add transport confidentiality.

## Release integrity

- Published package tags, versions and assets are immutable.
- Formal archives are produced in clean GitHub Actions runs and published only
  after protected environment approval.
- Do not use manual asset overwrite or replacement to remediate a bad release;
  publish a new version.
