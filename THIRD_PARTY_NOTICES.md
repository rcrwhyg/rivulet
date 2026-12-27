# Third-party notices

No third-party runtime dependency is currently adopted by Rivulet.

Rivulet-owned source and documentation are dual-licensed under
Apache-2.0 OR MIT. Development and interoperability testing may use optional
external programs installed separately by the operator; those tools are not
distributed with Rivulet and are not runtime or build dependencies.

No GPL or AGPL code is included in this repository. Rivulet shared libraries
use the Zig standard library's `std.crypto` as their only approved base
cryptographic primitive provider (ADR 0008). Zig 0.17.1 provides no TLS server;
TLS server transport selection is explicitly deferred.
