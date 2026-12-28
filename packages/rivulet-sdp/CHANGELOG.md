# Changelog

All notable changes to `rivulet-sdp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction from the canonical Rivulet RTSP and
  WebRTC SDP cores.
- Shared SDP types for media kinds, directions, fingerprints, RTP maps,
  header extensions, candidates and transport-neutral IP endpoints.
- Constrained WebRTC WHIP/WHEP offer/answer parser and builder.
- Constrained RTSP `RTP/AVP` session description builder and parser.
- Exact wire vectors, ownership cleanup, malformed input, attribute mutation
  and truncation coverage.
- Shared SDP types remain at the package root; WebRTC operations are exposed
  only through `sdp.webrtc` and RTSP operations through `sdp.rtsp`.
