# Changelog

All notable changes to `rivulet-srt` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone extraction of the SRT framing codec, handshake state
  machines, flow control, TSBPD queue, congestion controller, RTT estimator
  and adaptive ACK-frequency controller.
- Renamed the public framing submodule from `wire` to `framing` under ADR 0012.
- Removal of `rivulet-core` and `rivulet-media` dependencies from the protocol
  core; the Rivulet stream-id mapping remains in the product adapter layer.
- Existing SRT protocol tests preserved with a package boundary smoke test.
- Added `srt.crypto` KM message codecs, PBKDF2-HMAC-SHA1 KEK derivation,
  RFC 3394 AES key wrap/unwrap, AES-128/256 AES-CTR payload protection and
  key-material zeroization.
- Caller-listener and rendezvous handshakes now negotiate independent
  direction keys through `SECDIST` and emit KMRSP error states for bad secrets
  or unsupported crypto modes.
- Corrected Handshake Extension Message `SRT Version` to advertise SRT library
  version `1.5.0` (`0x00010500`) instead of the HSv5 protocol number `5`.
- Removed an incorrect listener CIF peer-address equality check while retaining
  source-bound SYN-cookie validation and compatibility with cross-host
  caller/listener handshakes.
- Listener HSRSP and rejection handshakes now advertise the listener's
  configured Initial Packet Sequence Number; callers record the listener ISN
  for receive-window initialization, matching libsrt 1.5.x behavior.
- Added libsrt 1.5.x-compatible shared-key and echoed-KMRSP fallback when a
  peer does not advertise `SECDIST`.
