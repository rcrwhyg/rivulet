# rivulet_dtls

`rivulet-dtls` is a standalone pure-Zig, sans-I/O DTLS 1.2 protocol package
for the WebRTC P-256 ECDSA/SHA-256 + AEAD profile. It depends only on the Zig
standard library and the approved `rivulet-srtp` package.

## Scope

- bounded DTLS record framing, handshake headers, fragmentation and
  reassembly;
- ClientHello/ServerHello, HelloVerifyRequest cookies and WebRTC extension
  negotiation;
- P-256 ECDHE key agreement, ECDSA authentication and certificate helpers;
- SHA-256/SHA-384 transcript hashing, TLS 1.2 PRF and AEAD key schedules;
- AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 record protection;
- bounded self-signed P-256 X.509 certificate validation and package-owned
  `Fingerprint` binding; SDP fingerprint mapping belongs in the WebRTC adapter;
- RFC 5705 keying-material export and RFC 5764 DTLS-SRTP session-key binding;
- AES-128/256-GCM DTLS-SRTP profile selection, package-owned fingerprint
  verification and RFC 7714 directional key derivation through
  `dtls.dtls_srtp`;
- client/server handshake state machine with cookies, mutual authentication,
  epoch/sequence management, renegotiation and retry scheduling.

The package owns no sockets, timers, UDP dispatch, DTLS transport composition,
media pipelines, CLI/configuration, registry, metrics or ICE/SDP signaling
policy. Parsed handshake fields borrow the caller's handshake body;
`DtlsHandshake` owns its handshake buffers and must be released with `deinit`.

## Dependency status

`rivulet-dtls` is at development version `0.0.0-dev`. Its development manifest
uses the canonical workspace sibling path `../rivulet-srtp`, accepted only by
the development dependency audit. The release audit rejects all `.path`
dependencies; before any formal release, `rivulet-srtp` must be pinned through
an approved immutable URL plus fixed Zig package hash entry. No tag or release
is currently created.

## API

```zig
const dtls = @import("rivulet_dtls");

var handshake = try dtls.handshake_state.DtlsHandshake.init(
    allocator,
    config,
);
defer handshake.deinit();

var outcome = try handshake.start();
defer outcome.deinit(allocator);

const dtls_srtp = dtls.dtls_srtp;
const keys = try dtls_srtp.deriveSessionKeys(
    .aes_128_gcm,
    .client,
    exported_bytes,
    remote_fingerprint,
);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
