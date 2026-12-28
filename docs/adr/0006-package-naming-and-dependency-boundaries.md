# ADR 0006: Package naming and dependency boundaries

## Status

Accepted

## Context

Shared Rivulet libraries need public names that describe a protocol or a
capability, not internal implementation layers. Names such as `-wire`,
`rivulet-rtc`, or `rivulet-media-core` expose an architecture taxonomy that
should instead be enforced by package boundaries, dependency rules and
structure audits.

Batch 0 establishes the naming registry and dependency contract without
creating empty packages or splitting any RTP, STUN, SDP or other protocol
implementation.

## Decision

1. Public package directories live at `packages/rivulet-<name>/`.
2. The Zig package symbol uses underscores, for example `.rivulet_rtp`, and
   the exported Zig module name uses underscores, for example `rivulet_rtp`.
3. Public package names use natural protocol or capability names. The
   following names are the approved batch-0 naming registry:
   - `rivulet-rtp`
   - `rivulet-rtcp`
   - `rivulet-rtp-analysis`
   - `rivulet-sdp`
   - `rivulet-sdp-negotiation`
   - `rivulet-stun`
   - `rivulet-ice`
   - `rivulet-ice-agent`
   - `rivulet-turn`
   - `rivulet-turn-client`
   - `rivulet-turn-server`
   - `rivulet-rtp-h264`
   - `rivulet-rtsp`
   - `rivulet-rtsp-session`
   - `rivulet-rtmp`
   - `rivulet-rtmp-session`
   - `rivulet-srt`
   - `rivulet-srt-session`
   - `rivulet-dtls`
   - `rivulet-srtp`
   - `rivulet-dtls-srtp`
   - `rivulet-sip`

   Amended by ADR 0011: `rivulet-dtls-srtp` and `rivulet-rtsp-session` are
   retired as public package names and consolidated into `rivulet-dtls` and
   `rivulet-rtsp` respectively.

   Further amended by ADR 0012: the active public package set is reduced to
   12 packages and speculative uncreated names are removed from the active
   registry.
4. The `-wire` suffix is cancelled. Public package names must not use `wire`,
   `codec`, `core`, or similar internal layer words as a hyphen-delimited name
   component.
5. Architecture layers are expressed through package boundaries, dependency
   direction, structure audits and dependency-deny policy, not through public
   package names.
6. A pure protocol package may depend on the Zig standard library and other
   approved pure protocol packages. For example, `rivulet-ice` may depend on
   `rivulet-stun`.
7. Pure protocol packages must not depend on media pipelines, network or
   event-loop adapters, server/registry/control layers, configuration,
   observability or Prometheus metrics, or product/application layers.
8. Release package dependencies use approved URL plus fixed hash entries.
   `.path`, Git and submodule dependencies are forbidden in release package
   manifests. Development workspace manifests may reference another approved
   pure protocol sibling package only through its canonical
   `../rivulet-<name>` path; release audits reject workspace path dependencies.
9. Adding a public package name requires updating this ADR, the package
   registry in `policy/deny.toml`, and the structure/dependency audit in the
   same review.
10. Batch 0 does not create all approved packages and does not create empty
    package directories. A package is created only when its implementation and
    boundary are ready for extraction.

## Consequences

- External consumers see protocol-oriented names rather than Rivulet's
  internal layering.
- Package dependency direction can evolve without renaming public packages.
- `policy/deny.toml` and `scripts/check_repository.zig` become the executable
  source of truth for package naming and dependency checks.
- Premature package creation and mass migration are explicitly avoided.
