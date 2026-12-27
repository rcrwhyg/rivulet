# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source path before extraction:
  - `libs/protocols/src/rtsp/session.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-rtsp` and `rivulet-sdp` packages. The development manifest links the
siblings through canonical workspace paths `../rivulet-rtsp` and
`../rivulet-sdp`; the release audit rejects those paths until approved URL plus
fixed hash entries exist. Extraction preserves RTSP session transitions and
wire behavior while moving the pure state machine out of the product layer.
