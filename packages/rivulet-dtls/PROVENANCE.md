# Provenance

This package contains original Rivulet source code extracted from:

- repository: `rcrwhyg/rivulet`
- source paths before extraction:
  - `libs/crypto-transport/src/webrtc_dtls.zig`
  - `libs/crypto-transport/src/webrtc_dtls_handshake.zig`
  - `libs/crypto-transport/src/webrtc_dtls_hello.zig`
  - `libs/crypto-transport/src/webrtc_dtls_ecdhe.zig`
  - `libs/crypto-transport/src/webrtc_dtls_key_schedule.zig`
  - `libs/crypto-transport/src/webrtc_dtls_cipher.zig`
  - `libs/crypto-transport/src/webrtc_dtls_exporter.zig`
  - `libs/crypto-transport/src/webrtc_dtls_srtp.zig`
  - `libs/crypto-transport/src/webrtc_dtls_x509.zig`
  - `libs/crypto-transport/src/webrtc_dtls_handshake_state.zig`
- license: `Apache-2.0 OR MIT`
- package version: `0.0.0-dev`

The implementation was authored for Rivulet and does not copy third-party
source code. Runtime code uses the Zig standard library and the approved
`rivulet-srtp` package. The development manifest links that package through
the canonical workspace path `../rivulet-srtp`; the release audit rejects the
path until a pinned URL plus fixed hash entry is approved. ADR 0011 folded the
former `rivulet-dtls-srtp` keying package into the `dtls_srtp` submodule.
ADR 0012 moved the `Fingerprint` type into this package so DTLS no longer
depends on SDP. Extraction preserves DTLS framing, keying and handshake
behavior, removes the `rivulet-core` error-set dependency, and keeps all
protocol tests under the package test target.
