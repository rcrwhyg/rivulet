# rivulet_dtls_srtp

`rivulet-dtls-srtp` is a standalone pure-Zig, sans-I/O DTLS-SRTP keying
contract package. It depends only on the Zig standard library and the approved
`rivulet-sdp` and `rivulet-srtp` packages.

## Scope

- AES-128-GCM (`0x0007`) and AES-256-GCM (`0x0008`) DTLS-SRTP profiles;
- client/server DTLS role handling and directional send/receive key mapping;
- RFC 7714 AES-CM PRF session-key derivation from exported keying material;
- bounded SRTP and SRTCP configuration generation with explicit key cleanup;
- RFC 7714 exported-keying-material buffers and SDP fingerprint verification.

The package owns no DTLS handshake or record state, sockets, timers, SRTP
packet replay state, media pipelines, configuration or metrics. The separate
DTLS record/handshake layers supply master secrets and use
`rivulet-dtls-srtp` to validate fingerprints and install directional SRTP/SRTCP
keys.

## Dependency status

`rivulet-dtls-srtp` is at development version `0.0.0-dev`. Its development
manifest uses canonical workspace sibling paths `../rivulet-sdp` and
`../rivulet-srtp`, accepted only by the development dependency audit. The
release audit rejects all `.path` dependencies; before any formal release,
both dependencies must be pinned through approved immutable URL plus fixed Zig
package hash entries. No tag or release is currently created.

## API

```zig
const dtls_srtp = @import("rivulet_dtls_srtp");

var keys = try dtls_srtp.deriveSessionKeys(
    .aes_128_gcm,
    .client,
    exported_bytes,
    remote_fingerprint,
);
defer keys.deinit();
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
