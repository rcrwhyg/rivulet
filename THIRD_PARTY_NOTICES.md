# Third-party notices

No third-party runtime dependency is currently adopted by Rivulet.

Rivulet-owned source and documentation are dual-licensed under
Apache-2.0 OR MIT. Development and interoperability testing may use optional
external programs installed separately by the operator; those tools are not
distributed with Rivulet and are not runtime or build dependencies.

External dependencies are approved only through `policy/deny.toml` and ADR
0013. Each approved dependency must record its upstream source URL, fixed
hash, SPDX license expression, license text under `licenses/third-party/`,
license SHA-256, supported platforms and static or explicitly approved dynamic
linkage. The deny audit checks these records and requires this file to name
each approved dependency and license.

Rivulet prefers the Zig standard library and Zig ecosystem, including
`std.crypto`, before C libraries. Third-party crypto and TLS libraries are
allowed only after the per-library security review required by ADR 0008 and
ADR 0013. GPL, AGPL, SSPL and BUSL dependencies are denied by default; weak
copyleft licenses require an explicit review record. No GPL or AGPL code is
currently included in this repository.

Zig 0.17.1 provides no TLS server; TLS server transport selection remains
explicitly deferred until a concrete feature requires it.
