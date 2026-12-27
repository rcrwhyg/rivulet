# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source path before extraction: `libs/crypto-transport/src/webrtc_stun.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. It uses only the Zig standard library. Extraction removed the
`rivulet-core` error-set dependency in favor of a local std-only `StunError`,
hardened builder allocation cleanup and address-offset/oversized-attribute
guards, and added expanded package tests without changing the STUN wire
behavior.
