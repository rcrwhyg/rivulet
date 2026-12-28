# rivulet_rtsp

`rivulet-rtsp` is a standalone pure-Zig, sans-I/O RTSP 1.0 wire package. It
depends only on the Zig standard library and the approved `rivulet-rtp` and
`rivulet-sdp` packages.

## Scope

- bounded RTSP request and response parsing and deterministic rendering;
- method classification and explicit header/body ownership;
- RTP-over-TCP interleaved framing (`$` channel frames) and incremental
  reassembly;
- transport negotiation for UDP, interleaved TCP and SSRC policy;
- interleaved channel routing with RTP payload-type and SSRC validation.
- DESCRIBE, SETUP, PLAY, PAUSE and TEARDOWN session transitions, SDP
  rendering and router binding through `rtsp.session`.

The package owns no sockets, timers, media producers or session registry.
The `session` submodule provides the sans-I/O RTSP state machine.

## Dependency status

`rivulet-rtsp` is at development version `0.0.0-dev`. Its manifest uses the
canonical workspace paths `../rivulet-rtp` and `../rivulet-sdp`, accepted only
by the development dependency audit. The release audit rejects all `.path`
dependencies; formal release requires approved URLs plus fixed Zig package
hashes. No tag or release exists.

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
