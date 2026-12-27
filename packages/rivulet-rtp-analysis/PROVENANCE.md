# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/crypto-transport/src/webrtc_rtcp_feedback.zig`
  - `libs/crypto-transport/src/webrtc_rtp_extensions.zig`
  - `libs/crypto-transport/src/webrtc_rtp_extension_map.zig`
  - `libs/crypto-transport/src/webrtc_twcc.zig`
  - `libs/crypto-transport/src/webrtc_bandwidth.zig`
  - `libs/crypto-transport/src/webrtc_rtcp_schedule.zig`
  - `libs/crypto-transport/src/webrtc_keyframe.zig`
  - `libs/crypto-transport/src/webrtc_rtx_suppress.zig`
  - `libs/crypto-transport/src/webrtc_rtx.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-rtp` packet codec. The development manifest links that package through
the canonical workspace path `../rivulet-rtp`; the release audit rejects the
path until an approved URL plus fixed hash entry exists. Extraction preserves
wire behavior and moves feedback, extension, TWCC, scheduling, RTX and
bandwidth primitives out of the product crypto-transport layer.
