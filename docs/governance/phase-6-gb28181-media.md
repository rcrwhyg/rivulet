# Phase 6 GB28181 RTP/PS media milestone

Status: verified locally on 2026-12-08 for the bounded RTP/MPEG-PS-to-media
subset.
Lifecycle ID: `P6-GB28181-MEDIA`.

## Scope delivered

- `libs/protocols/src/gb28181/media.zig` adds a sans-I/O streaming MPEG-PS
  demuxer covering:
  - MPEG-1 (12-byte) and MPEG-2 (14-byte plus stuffing) pack headers;
  - system headers, program stream maps, padding, private stream 2 and program
    end codes;
  - MPEG-1 and MPEG-2 PES headers, PTS/DTS, timestamp-less and timestamped
    packets, private stream 1, audio and video stream IDs;
  - zero-length video PES delimited by the next valid PS start code while
    ignoring H.264 Annex B start codes inside payloads;
  - bounded buffering, byte-at-a-time streaming, garbage resynchronization,
    malformed-header rejection and explicit `finish` truncation checks.
- A bounded RTP receiver binds one payload type and SSRC, reorders a small
  window, suppresses duplicates and stale packets, resynchronizes on bounded
  gaps or timestamp changes, resets PS state after gaps/SSRC changes and
  exposes lifetime counters.
- A bounded H.264 Annex B access-unit assembler reassembles NALs and access
  units split across PES boundaries. Boundaries are structural (AUD, parameter
  sets after a picture, and `first_mb_in_slice == 0`); IDR NAL type 5 marks
  keyframes. No slice payload is decoded or transcoded.
- `MediaBridge` forwards validated H.264 access units and optional configured
  opaque audio PES payloads to `media.Pipeline` consumers with explicit packet
  ownership, track clock-rate timestamp scaling, monotonic per-bridge
  sequence numbers, RTP timestamp fallback and gap/SSRC assembler reset.
  `finish` flushes the final buffered access unit.
- `apps/rivulet-tools/phase6_gb28181_media_validate.zig` is a development-only
  native validator that wraps a recorded PS file in RTP, exercises the same
  parser and bridge, counts delivered consumers and checks the final flush.
- `scripts/interop/phase6_gb28181_media_interop.py` uses a local FFmpeg binary
  only to generate synthetic H.264 MPEG-1 and MPEG-2 Program Stream fixtures
  and runs the validator against both. Neither FFmpeg nor the validator is a
  Rivulet runtime dependency or package.

## Verification

- `zig fmt --check apps libs tests scripts packages build.zig`
- fresh-cache `zig build test --cache-dir
  $TMPDIR/rivulet-gb28181-media-final-cache-4 --summary all`: 57/57 build
  steps and 507/507 tests passed, including the 28/28 `rivulet-protocols`
  module run.
- `zig build`: builds the CLI, Phase 4 validator and
  `rivulet-phase6-gb28181-validate`.
- `./scripts/check_pure_zig.sh`
- `python3 -B scripts/interop/phase6_gb28181_media_interop.py --ffmpeg
  $FFMPEG --validator
  zig-out/bin/rivulet-phase6-gb28181-validate`:
  - `mpeg` fixture (MPEG-1 pack/PES): `pes=4 frames=5 keyframes=1 bytes=6897`;
  - `vob` fixture (MPEG-2 pack/PES): `pes=4 frames=5 keyframes=1 bytes=6897`;
  - both report `ok=true` and `external_network=false`.
- Repository policy, lifecycle, package, formatting, diff and line-width
  checks pass.

## Boundaries

- This milestone delivers the sans-I/O RTP/PS media path and media pipeline
  publication; it does not add a UDP media socket listener, SIP INVITE/SDP
  media negotiation, codec decoding, transcoding, recording or ONVIF.
- Physical GB28181 device certification remains blocked under
  `P6-GB28181-DEVICE-INTEROP`; synthetic and recorded media validation is not
  physical-device certification.
- `P6-ONVIF` was not part of this milestone; its separate bounded subset is
  recorded in `phase-6-onvif.md`.
- No tag, push, GitHub Release or remote repository operation was performed.
