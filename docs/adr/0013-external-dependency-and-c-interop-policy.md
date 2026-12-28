# ADR 0013: External dependency and C interoperability policy

## Status

Accepted. Supersedes ADR 0002 and amends ADR 0005, ADR 0006, ADR 0008 and
ADR 0009.

## Context

Rivulet serves a cross-platform streaming media server and reusable library
family. Zig remains the preferred implementation language, but pure Zig is a
preference rather than a closed boundary. Zig can integrate the C ecosystem
directly, and mature cross-platform C libraries can be the right choice when
reinventing a complex protocol, codec, cryptographic or transport component
would add risk without serving a product need.

Previous policy rejected third-party C/C++ runtime dependencies and
third-party cryptography categorically. That rule protected portability and
auditability, but it also excluded well-maintained cross-platform libraries
without a concrete technical reason. The replacement policy must preserve
portability, reproducibility, security review and license compliance while
allowing justified dependencies.

## Decision

1. **Zig preference and clear evaluation order.**
   - Prefer existing Rivulet code, the Zig standard library and maintained
     Zig ecosystem packages when they meet the capability, correctness,
     performance and cross-platform requirements.
   - Do not rewrite a mature, complex capability merely to preserve a
     pure-Zig rule.
   - When a Zig implementation does not meet the requirement, an approved
     cross-platform C library is a valid candidate. Keep the public API
     Rivulet-owned and isolate the third-party interface.

2. **Cross-platform requirement.**
   - External dependencies used by shared packages must build and pass
     verification on Linux, macOS and Windows (`linux`, `macos`, `windows`).
     Linux and Windows are PR gates; macOS is validated by the macOS workflow
     and is required by the release workflow before draft creation.
   - FreeBSD remains an optional manual portability target unless a package
     later opts into it.
   - Do not depend on system-installed libraries or target-specific package
     managers for published packages. Dependencies are pinned from source or
     from a fixed package archive and built reproducibly by Zig.

3. **Pinned source and linkage.**
   - Every external dependency must be recorded in `policy/deny.toml` with an
     `https://` URL and a fixed Zig package hash or equivalent content hash.
   - Release packages forbid `.path`, Git and submodule dependencies.
   - Static linkage is the default and preferred mode, including for C
     libraries compiled from pinned source.
   - Dynamic linkage is allowed only with an explicit, non-empty
     `linkage_exception` in the approved dependency record.
   - C libraries enter as pinned external dependencies or approved Zig build
     wrappers. Unapproved native source or prebuilt binary files in Rivulet
     trees are rejected by the deny audit.

4. **License compliance is enforced by the deny audit.**
   - `scripts/check_repository.zig -- deny` validates every approved
     dependency against `policy/deny.toml`.
   - License handling is split into:
     - `allowed_dependency_licenses`: permissive identifiers allowed without
       extra license review;
     - `review_required_dependency_licenses`: weak-copyleft identifiers that
       require a non-empty `license_review_ref`;
     - `denied_dependency_licenses`: identifiers rejected for dependencies.
   - Every dependency must declare an SPDX expression that the deny audit
     parses and validates.
   - Every external dependency must provide a checked-in license text under
     `licenses/third-party/` and a matching lowercase SHA-256
     (`license_file`, `license_sha256`).
   - The deny audit checks the license file exists, is non-empty and matches
     the recorded hash; it also requires `THIRD_PARTY_NOTICES.md` to name the
     dependency and its license.
   - A package that uses an external dependency must record the dependency
     in its own `NOTICE` and `PROVENANCE.md`.
   - GPL, AGPL, SSPL and similar reciprocal or source-available licenses are
     denied by default. Weak-copyleft and exception cases require an explicit
     review record.

5. **Crypto and TLS are in scope.**
   - Cryptographic and TLS dependencies follow the same order:
     Zig standard library first, then the Zig ecosystem, then an approved C
     library when the earlier options do not meet the requirement.
   - Every crypto/TLS dependency must be tagged
     `category = "crypto_tls"` and include a non-empty `security_review_ref`.
   - The review covers protocol coverage, certificate validation, SNI/ALPN
     where applicable, constant-time and authentication behavior, memory and
     concurrency safety, CVE monitoring and upgrade responsibility.
   - Crypto/TLS changes require protocol vectors, negative authentication
     tests, tamper tests and replay tests; local round trips alone are not
     acceptance evidence.
   - `std.crypto` remains the preferred base provider and stays bound to the
     Zig 0.17.1 baseline. TLS server transport selection remains deferred
     until a concrete feature requires it; this ADR makes C libraries valid
     candidates for that future evaluation, not pre-approved defaults.

6. **Architectural boundaries remain unchanged.**
   - Protocol cores remain sans-I/O. A third-party C dependency may implement
     a stateless or bounded transform behind a Rivulet-owned interface, but
     must not introduce sockets, event loops or unmanaged background threads
     into a sans-I/O package.
   - Public APIs use Zig types and explicit ownership. C pointers, global
     mutable state and library-specific error models stay behind the adapter.
   - Zig 0.17.1 has removed `@cImport`; C header translation uses the approved
     `translate_c` workflow or explicit C ABI declarations.

7. **No implicit approval.**
   - A policy entry, Zig ecosystem package or C library is not approved
     merely because it is popular or cross-platform.
   - Approval requires the `policy/deny.toml` record, license and platform
     evidence, tests and the applicable review references.

## Consequences

- ADR 0002's pure-Zig-only rule is superseded. Existing pure-Zig packages
  remain valid and need no immediate rewrite.
- ADR 0005 and ADR 0006 dependency rules now allow approved external
  dependencies while preserving package scope and sans-I/O boundaries.
- ADR 0008's blanket ban on third-party cryptography is replaced by the
  Zig-first evaluation order and explicit per-library security review.
- ADR 0009 and GitHub CI treat `scripts/check_repository.zig -- deny` as the
  single gate for dependency, license and native-source policy.
- No third-party runtime dependency is approved by this ADR alone; each
  candidate still requires its own policy entry and review evidence.
