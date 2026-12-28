# rivulet_srtp

`rivulet-srtp` is a standalone pure-Zig, sans-I/O SRTP/SRTCP transform package.
It depends only on the Zig standard library and the approved `rivulet-rtp`
package.

## Scope

- AES-128-GCM and AES-256-GCM SRTP RTP protection and unprotection;
- AES-128-GCM and AES-256-GCM SRTCP compound packet protection and
  unprotection, using `rivulet_rtp.rtcp` for compound RTCP validation;
- RFC 7714 IV layout and explicit RTP/SRTCP authentication tags; SRTCP uses
  `first 8 RTCP bytes || ciphertext || tag || ESRTCP(E|index)` as required by
  RFC 7714 Section 9.2;
- bounded per-SSRC ROC unwrapping and sliding replay windows;
- RTP padding-preserving protection and datagram pass-through helpers;
- SRTCP E-bit, index and out-of-order validation with tamper rejection;
- bounded SSRC stream tables, packet-size checks and key zeroization.

The package owns no sockets, timers, DTLS handshakes, exported keying-material
negotiation, configuration, metrics or media pipelines. Callers supply session
keys and unique packet sequence/index tuples. `SrtpRtpContext` and
`SrtcpContext` own bounded replay state and must be released with `deinit`.

## Dependency status

`rivulet-srtp` is at development version `0.0.0-dev`. Its development manifest
uses the canonical workspace sibling path `../rivulet-rtp`, accepted only by
the development dependency audit. The release audit rejects all `.path`
dependencies; before any formal release, `rivulet-rtp` must be pinned through
an approved immutable URL plus fixed Zig package hash entry. No tag or release
is currently created.

## API

```zig
const srtp = @import("rivulet_srtp");

var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
defer send.deinit();

const protected_wire = try send.protectRtp(allocator, rtp_wire);
defer allocator.free(protected_wire);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
