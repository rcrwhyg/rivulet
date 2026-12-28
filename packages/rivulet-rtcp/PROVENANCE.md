# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/protocols/src/rtsp/rtcp.zig`
  - `libs/crypto-transport/src/webrtc_rtcp_feedback.zig`
  - `libs/crypto-transport/src/webrtc_twcc.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. It uses only the Zig standard library.

During package extraction, partial compound parsing cleanup was hardened and
APP/SDES/BYE length validation was corrected for public package use.
ADR 0011 moved RTCP feedback and TWCC wire codecs into this package while
stateful bandwidth and scheduling control remain in `rivulet-rtp-analysis`.
