# Provenance

This package contains original Rivulet source code consolidated from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/crypto-transport/src/webrtc_sdp.zig`
  - `libs/protocols/src/rtsp/sdp.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. It uses only the Zig standard library. The extraction replaces
the duplicated SDP definitions with one canonical package, moves the candidate
endpoint representation off the STUN wire module, and adds bounded malformed,
mutation and truncation tests without changing the existing constrained wire
profiles.

The `structured` RFC 8866 parser, attribute views, diagnostics, limits and
renderer are original Rivulet code derived from the IETF specifications and the
Zig standard library only. No third-party SDP implementation is incorporated.
