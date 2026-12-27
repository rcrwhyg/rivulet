# ADR 0007: Version, tag and release governance

## Status

Accepted

## Context

Shared protocol libraries will evolve incrementally while their wire behavior
and APIs mature. Publishing a stable major version too early would create
compatibility expectations that the project does not intend to promise.
Package releases also need immutable identifiers and an auditable, clean-room
path from a protected commit to published archives.

## Decision

1. Every shared package remains in the `0.x.y` major line. Rivulet does not
   preset, promise or automatically publish `1.0.0` or any higher major
   version.
2. Development versions may use `0.0.0-dev`. No tag or GitHub Release may be
   created from a development version without an explicit human instruction.
3. Publishable versions begin at `0.1.0-rc.1` and `0.1.0`. Release candidates
   use `-rc.<N>` and are published as GitHub prereleases.
4. Within `0.x`, patch releases primarily contain fixes; minor releases may add
   capabilities and may include API adjustments accompanied by migration
   notes. Rivulet does not promise permanent API compatibility across `0.x`.
5. Published version numbers, Git tags and release archive assets are
   immutable. They must never be reused, moved or overwritten. A fix is
   published as a new version.
6. One strict package tag identifies one package and one version:
   `rivulet-<name>-v<version>`, for example `rivulet-rtp-v0.1.0` or
   `rivulet-rtp-v0.1.0-rc.1`.
7. Formal release assets are built, tested, hashed and published only from a
   clean GitHub Actions checkout. Developers may run local tests, package
   dry-runs, pre-commit checks and create and push a signed tag, but must not
   manually build and upload formal release assets.
8. Tag pushes trigger the release workflow. `workflow_dispatch` is dry-run
   only and can never publish a release.
9. Before drafting a release, automation must verify:
   - the tag format and annotated tag object;
   - tag package name and version match the package manifest and `CHANGELOG.md`;
   - the package major version is zero and the version is publishable;
   - the tagged commit is in protected `main` history;
   - the commit's CI workflow has passed;
   - package dependencies use approved URL plus fixed hash values without
     `.path`, Git or submodules;
   - package contents pass the approved allowlist and exclude product layers,
     media pipelines, registry code, agent documents and unapproved files.
10. Tag creation and updates are restricted through a protected GitHub Tag
    Ruleset to designated maintainers. Signed annotated tags are recommended
    and must be enforced by repository rules where available.
11. Release jobs run in a protected GitHub Environment named
    `package-release` with required human approval. The workflow first creates
    a draft release, then requires a separate approval before publishing it.
12. Assets are uploaded without overwrite or clobber modes. Every release
    contains `SHA256SUMS`, the Zig package hash, `release-manifest.json`, and
    the package archive.
13. Before publication, automation performs a clean-consumer smoke test using
    the archive URL and fixed Zig package hash, with no path dependency.
14. No release occurs without an explicit human instruction. CI and local
    development never publish automatically.

## Consequences

- Package consumers must review `0.x` minor-release migration notes.
- Broken releases cannot be patched in place; every fix consumes a new version
  and a new immutable tag.
- `scripts/check_repository.zig version-guard` and the release workflow enforce
  the policy.
- A version guard rejects non-zero major versions by default.
