# ADR 0004: Phase order

## Status

Accepted

## Decision

The implementation order is:

1. Repository, policy, CI and workspace scaffold.
2. `rivulet-net` and `rivulet-media`.
3. Rivulet control API, configuration, events and metrics.
4. RTMP and RTSP.
5. MP4/fMP4, MPEG-TS and HLS.
6. SRT and WebRTC.
7. GB28181, SIP, ONVIF.
8. Production hardening, clustering and release engineering.

## Consequences

- No application protocol implementation starts before the media core is stable.
- The first release targets common passthrough live streaming.
- Transcoding is not a Phase 0 target.
- Batch 0 shared-package governance and CI/CD preparation may land before Phase 8
  release engineering without starting package extraction or authorizing releases.
