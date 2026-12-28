# ADR 0005: Library-family monorepo and independent releases

## Status

Accepted; amended by ADR 0006, ADR 0007, ADR 0008, ADR 0009 and ADR 0013.

## Context

Rivulet is delivered as a streaming media server, but much of its implementation
is reusable outside the server: sans-I/O protocol state machines, media
formats, RTC and SRT transport cores, media primitives, and observability
infrastructure.

External Zig consumers need to adopt bounded capabilities without adopting
Rivulet's CLI, configuration, Control API, registry, runtime or deployment
model. External adoption validates package boundaries, but must not force
premature API freezes or interrupt Rivulet's ongoing development.

## Decision

1. Keep one GitHub repository, `rcrwhyg/rivulet`, as the source of truth and
   workspace.
2. Structure reusable public capabilities as independent Zig packages under
   `packages/rivulet-<name>/`, each with its own `build.zig`, `build.zig.zon`,
   `src/`, README, CHANGELOG, license, notice and provenance files. Existing
   internal workspace modules under `libs/` remain in place until a concrete
   package is extracted. The root build remains a workspace aggregator and
   development consumer.
3. Publish libraries independently from that repository using strictly
   package-scoped tags such as `rivulet-rtp-v0.1.0` and GitHub Release assets.
   A release archive contains the package's `build.zig.zon` at its root, and
   consumers pin the archive URL and Zig package hash. Separate GitHub
   repositories and a Zig package registry are not required.
4. Prefer a small number of packages with clear submodules over a large number
   of micro-packages.
5. ADRs and public project documentation must describe only Rivulet and
   generic external consumers. References to unrelated external projects,
   their licenses, release histories, or private integration context are
   prohibited.

## Library candidates

ADR 0006 supersedes the earlier broad `rivulet-rtc` and `rivulet-media-core`
candidates. The active package registry fixes the public naming registry,
package boundaries and dependency rules without creating speculative packages.
Approved protocol package names are recorded in ADR 0006 and
`policy/deny.toml`.

## Product-only boundaries

The following stay in the Rivulet server/application rather than becoming
generic shared libraries:

- `apps/rivulet`, CLI, configuration schema/defaults and service startup;
- Rivulet-specific StreamKey/registry/session lifecycle and policy metadata;
- product Control API routes and WHIP/WHEP signaling bound to Rivulet
  resources;
- registry- and metrics-bound SRT/WebRTC runtime adapters and listener
  composition;
- product event/audit schemas, deployment concerns and operator workflows.

## Shared-core engineering rules

- Shared library cores remain sans-I/O and owned explicitly. Zig is the
  preferred implementation; approved cross-platform external dependencies,
  including statically linked C libraries, are allowed only under ADR 0013
  and the deny policy in `policy/deny.toml`.
- Cryptographic and TLS primitives prefer `std.crypto` and the Zig ecosystem;
  approved C libraries may supplement them after the security review required
  by ADR 0008 and ADR 0013.
- Accept explicit allocators, timestamps/clocks and randomness; bound queues,
  buffers, tables and loops; return owned or explicitly borrowed slices.
- Avoid forcing `rivulet-config`, `rivulet-observability`, `rivulet-server`,
  `rivulet-media` or `rivulet-net` on every consumer. Keep a shared base such
  as `rivulet-core` minimal and optional where possible.
- Before publishing protocol libraries, consolidate duplicate protocol
  definitions (currently RTP/RTCP and SDP appear in multiple paths) into one
  canonical implementation.
- Keep transport adapters optional so consumers can use `std.Io` or another
  runtime without adopting Rivulet's event-loop abstraction.

## Packaging and release rules

- Publish with GitHub Releases using strict package tags and assets
  (for example tag `rivulet-rtp-v0.1.0` and asset
  `rivulet-rtp-0.1.0.tar.gz`). GitHub Packages is not a generic Zig package
  registry. See ADR 0007 and ADR 0009.
- A package archive's root must contain `build.zig.zon`; GitHub's automatic
  monorepo source archive is not a substitute for a per-package archive.
- Each package is self-contained or declares pinned URL dependencies on
  already-published Rivulet packages using an explicitly approved URL and
  fixed hash. Release package manifests forbid `.path`, Git and submodule
  dependencies.
- Include README, license and notice files in the package and in
  `build.zig.zon`'s `paths`. Consumers pin `.url` plus `.hash`.
- Initial publication requires per-package `zig fmt --check`, tests and build,
  golden/fuzz coverage where applicable, archive creation, clean consumer
  smoke test, and an explicit Zig version baseline (0.17.1).

## Licensing and external consumers

- All Rivulet libraries remain `Apache-2.0 OR MIT`.
- Package archives must include the applicable license and notice files.
- Every external dependency must be recorded in `THIRD_PARTY_NOTICES.md` and
  `policy/deny.toml`, with its license text, fixed source hash, supported
  platforms and linkage checked by the deny audit before publication.
- External consumers validate the package boundary; they do not dictate
  Rivulet's server APIs. A package can be consumed after it has a ready,
  documented release.

## Consequences

- Rivulet can contribute reusable Zig infrastructure without maintaining many
  repositories or pausing current protocol work.
- Packages gain independent versioning and release cadence while retaining a
  single development tree.
- All shared package versions remain `0.x.y`; there is no implied commitment
  to a `1.0.0` release.
- Packaging requires CI discipline: per-package manifests, archive roots,
  pinned hashes, license files and clean-consumer tests must stay aligned.
- Extraction is incremental: no mass migration or repository split occurs
  now; a package is extracted or published when a real consumer needs a
  bounded capability.
