# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source path before extraction: `libs/crypto-transport/src/webrtc_srtp.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-rtp` package. The development manifest links that package through the
canonical workspace path `../rivulet-rtp`; the release audit rejects the path
until a pinned URL plus fixed hash entry is approved. Extraction preserves
SRTP/SRTCP framing and replay-window behavior and moves tests to the package
integration target.
