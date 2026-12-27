# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/protocols/src/rtsp/errors.zig`
  - `libs/protocols/src/rtsp/message.zig`
  - `libs/protocols/src/rtsp/transport.zig`
  - `libs/protocols/src/rtsp/interleaved.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-rtp` packet codec. The development manifest links the sibling through
the canonical workspace path `../rivulet-rtp`; the release audit rejects the
path until an approved URL plus fixed hash entry exists. Extraction preserves
RTSP wire and interleaved framing behavior while leaving session policy in
`rivulet-rtsp-session`.
