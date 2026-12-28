# ADR 0014: Canonical package APIs without compatibility facades

## Status

Accepted

## Context

The shared protocol, codec and security capabilities have been extracted into
standalone packages under `packages/`. Earlier extraction work kept internal
compatibility facades and top-level re-exports so `libs/` consumers could keep
using pre-extraction names.

Rivulet is a new implementation and has no released package consumer that
depends on those names. Compatibility mirrors duplicate package APIs, add
layers to dependency resolution and allow package and facade signatures to
drift apart. They also hide which component owns a public type or operation.

## Decision

1. Each package is the canonical public API for its protocol or capability.
   Product code imports packages directly through the canonical module
   instances declared in `build.zig`.
2. `libs/` modules may contain product adapters, session composition and
   conversions between package models and Rivulet media, network, registry or
   policy models. They must not re-export package APIs as alternate public
   roots.
3. Compatibility aliases and transition facades are not required before a
   package is published. Removing a pre-release duplicate does not require a
   deprecation window.
4. Package roots expose only their owned shared types and explicit submodules.
   `rivulet-turn` exposes `errors`, `attributes`, `framing`, `client` and
   `server`. `rivulet-sdp` keeps shared SDP types at its root while WebRTC and
   RTSP operations live under `webrtc` and `rtsp`.
5. Conversions that genuinely belong to the product layer remain in `libs/`.
   Examples include Rivulet SRT stream-id mapping and SDP-to-DTLS fingerprint
   adaptation. These adapters expose only product-oriented helpers, not copies
   of package types.
6. `build.zig` passes one canonical module instance for each package to every
   consumer so type identity is consistent across module boundaries.

## Consequences

- `libs/protocols` contains product media adapters and conformance helpers,
  without RTMP/RTSP/RTP/SDP package mirrors.
- `libs/crypto-transport` contains SRT/WebRTC/TURN session composition and
  narrow adapters, without STUN/SDP/DTLS/SRTP/ICE/SRT/RTP compatibility
  re-exports.
- Product modules and applications list the packages they use directly;
  `libs/crypto-transport` no longer depends on `libs/protocols`.
- Package API changes are reviewed at their owning package. Product adapters
  can change without creating a second public API copy.
- Package tests, integration tests and documentation use submodule-qualified
  imports (for example `rivulet_turn.client` and `rivulet_sdp.webrtc`).
