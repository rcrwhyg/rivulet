# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/crypto-transport/src/webrtc_turn.zig`
  - `libs/crypto-transport/src/webrtc_turn_server.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-stun` package. The development manifest links `rivulet-stun` through
the canonical workspace path `../rivulet-stun`; the release audit rejects that
path until a pinned URL plus fixed hash is approved. Extraction preserves TURN
attribute, framing and state-machine behavior and moves tests to the package
integration target. ADR 0012 keeps TURN client and server together with
explicit `attributes`, `framing`, `client` and `server` submodules.
