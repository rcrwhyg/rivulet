# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source path before extraction:
  `libs/crypto-transport/src/webrtc_dtls_srtp.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-sdp` and `rivulet-srtp` packages. The development manifest links those
packages through canonical workspace paths `../rivulet-sdp` and
`../rivulet-srtp`; the release audit rejects those paths until pinned URL plus
fixed hash entries are approved. Extraction preserves DTLS-SRTP fingerprint
binding and RFC 7714 keying behavior and moves tests to the package integration
target.
