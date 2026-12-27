# rivulet_rtsp_session

`rivulet-rtsp-session` is a standalone pure-Zig, sans-I/O RTSP session state
machine. It depends only on the Zig standard library and the approved
`rivulet-rtsp` and `rivulet-sdp` packages.

## Scope

- DESCRIBE, SETUP, PLAY, PAUSE and TEARDOWN state transitions;
- session identifier generation and duplicate-CSeq rejection;
- SDP session-description rendering through `rivulet-sdp`;
- UDP and interleaved TCP transport negotiation through `rivulet-rtsp`;
- interleaved router binding for negotiated tracks.

The package owns no sockets, timers, media producers, registry, configuration
or metrics. A product adapter binds media streams and network transports to the
pure state machine.

## Dependency status

`rivulet-rtsp-session` is at development version `0.0.0-dev`. Its manifest uses
canonical workspace paths `../rivulet-sdp` and `../rivulet-rtsp`, accepted only
by the development dependency audit. Release audits reject `.path`
dependencies; formal release requires approved immutable URL plus fixed hash
entries. No tag or release exists.

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
