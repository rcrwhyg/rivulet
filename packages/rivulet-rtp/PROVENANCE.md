# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/protocols/src/rtsp/rtp.zig`
  - `libs/protocols/src/rtsp/rtcp.zig`
  - `libs/crypto-transport/src/webrtc_rtp_extensions.zig`
  - `libs/crypto-transport/src/webrtc_rtp_extension_map.zig`
  - `libs/crypto-transport/src/webrtc_rtx.zig`
  - `libs/crypto-transport/src/webrtc_rtcp_feedback.zig`
  - `libs/crypto-transport/src/webrtc_twcc.zig`
  - `libs/crypto-transport/src/webrtc_bandwidth.zig`
  - `libs/crypto-transport/src/webrtc_rtcp_schedule.zig`
  - `libs/crypto-transport/src/webrtc_keyframe.zig`
  - `libs/crypto-transport/src/webrtc_rtx_suppress.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. It uses only the Zig standard library.

The `csrc` storage was changed from a borrowed parser-local slice to an inline
array during package extraction to remove a dangling-slice lifetime hazard.
ADR 0011 consolidated the RTP header-extension and RTX codecs into this
package. ADR 0012 consolidated RTCP codecs and stateful RTP/RTCP controllers
into this package so RTP/RTCP media transport remains one complete capability.
