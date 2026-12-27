# ADR 0001: Project name and licensing

## Status

Accepted

## Context

The project began as an independent pure-Zig media-server and
library-family initiative. It is not a translation or API-compatible clone of
any existing server.
It needs an independent identity and a permissive license.

## Decision

Use:

- Product name: **Rivulet Media Server**
- Short name: **Rivulet**
- CLI: **rivulet**
- Library prefix: **rivulet-**
- License: **Apache-2.0 OR MIT**
- Initial GitHub repository: **rcrwhyg/rivulet**

## Consequences

- No public artifact should use the former research placeholder name as its product identity.
- Users may choose either Apache-2.0 or MIT.
- Third-party code must be compatible with this dual-license model.
