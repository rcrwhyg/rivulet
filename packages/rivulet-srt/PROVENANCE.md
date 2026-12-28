# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/crypto-transport/src/srt.zig`
  - `libs/crypto-transport/src/srt_handshake.zig`
  - `libs/crypto-transport/src/srt_flow.zig`
  - `libs/crypto-transport/src/srt_tsbpd.zig`
  - `libs/crypto-transport/src/srt_congestion.zig`
  - `libs/crypto-transport/src/srt_rtt.zig`
  - `libs/crypto-transport/src/srt_ack_frequency.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses only the Zig standard library. Extraction
preserves SRT framing, handshake, flow, TSBPD, congestion, RTT and
ACK-frequency behavior while moving Rivulet-specific media stream-id mapping
to the crypto-transport product adapter layer.
