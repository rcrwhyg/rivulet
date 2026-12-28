# rivulet_sdp

`rivulet-sdp` is a standalone pure-Zig, sans-I/O SDP package consolidated from
Rivulet's RTSP and WebRTC signaling cores.

## Scope

- shared SDP primitives: media kinds, directions, SHA-256 fingerprints, RTP
  maps, ICE candidate types and transport-neutral IP endpoints;
- constrained WebRTC WHIP/WHEP offer parsing for RTP/SAVPF media sections,
  session and media-level ICE/DTLS attributes, RTP header extensions, `fmtp`,
  `rtcp-mux` and SCTP DataChannel sections;
- constrained WebRTC answer generation with BUNDLE grouping, fingerprint and
  setup attributes, selected payload types and optional candidates;
- constrained RTSP session description build/parse for `RTP/AVP` media lines,
  control attributes, `rtpmap` and bounded media counts.

This package intentionally preserves the constrained subsets already used by
Rivulet rather than claiming a complete general-purpose SDP implementation. It
does not own sockets, timers, ICE state, DTLS state, media pipelines, control
APIs or configuration. `Address` and `Endpoint` are plain data structures and do
not depend on the STUN wire package.

Shared SDP types and `parseRtpMap` are exposed at the package root. WebRTC
offer/answer operations live in `rivulet_sdp.webrtc`; RTSP session description
operations live in `rivulet_sdp.rtsp`.

## Ownership

- Parsed WebRTC offers borrow strings from the input SDP. `ParsedSdp` owns the
  `tracks` slice and each track's `extensions` slice; call `deinit(allocator)`.
- Parsed RTSP sessions borrow strings from the input SDP. `ParsedSession` owns
  only its `media` slice; call `deinit(allocator)`.
- `buildAnswer` and `rtsp.build` return caller-owned SDP bytes.

## API

```zig
const sdp = @import("rivulet_sdp");

var remote = try sdp.webrtc.parseOffer(offer_bytes, allocator);
defer remote.deinit(allocator);

const answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
    .local_ice_ufrag = "local-ufrag",
    .local_ice_password = "local-ice-password",
    .local_fingerprint = fingerprint,
    .session_id = "1234567890",
    .role = .publish,
});
defer allocator.free(answer);
```

```zig
const session = try sdp.rtsp.parse(allocator, description_bytes);
defer session.deinit(allocator);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
