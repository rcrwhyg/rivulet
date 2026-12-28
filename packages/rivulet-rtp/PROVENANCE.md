# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/protocols/src/rtsp/rtp.zig`
  - `libs/crypto-transport/src/webrtc_rtp_extensions.zig`
  - `libs/crypto-transport/src/webrtc_rtp_extension_map.zig`
  - `libs/crypto-transport/src/webrtc_rtx.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. It uses only the Zig standard library.

The `csrc` storage was changed from a borrowed parser-local slice to an inline
array during package extraction to remove a dangling-slice lifetime hazard.
ADR 0011 consolidated the RTP header-extension and RTX wire codecs into this
package so wire formats remain with the RTP protocol.
