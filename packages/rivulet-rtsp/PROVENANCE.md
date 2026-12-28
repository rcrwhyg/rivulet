# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/protocols/src/rtsp/errors.zig`
  - `libs/protocols/src/rtsp/message.zig`
  - `libs/protocols/src/rtsp/transport.zig`
  - `libs/protocols/src/rtsp/interleaved.zig`
  - `libs/protocols/src/rtsp/session.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-rtp` and `rivulet-sdp` packages. The development manifest links those
siblings through canonical workspace paths; the release audit rejects the
paths until approved URL plus fixed hash entries exist. ADR 0011 consolidated
the former `rivulet-rtsp-session` state machine into the `session` submodule
while preserving RTSP wire, interleaved framing and session behavior.
