# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/crypto-transport/src/webrtc_bandwidth.zig`
  - `libs/crypto-transport/src/webrtc_rtcp_schedule.zig`
  - `libs/crypto-transport/src/webrtc_keyframe.zig`
  - `libs/crypto-transport/src/webrtc_rtx_suppress.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-rtcp` wire codec. The development manifest links that package through
the canonical workspace path `../rivulet-rtcp`; the release audit rejects the
path until an approved URL plus fixed hash entry exists. ADR 0011 moved the
wire helpers to `rivulet-rtp`/`rivulet-rtcp` and kept stateful scheduling,
bandwidth, keyframe and RTX-suppression controllers here.
