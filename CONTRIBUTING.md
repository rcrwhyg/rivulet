# Contributing to Rivulet

## Non-negotiable rules

1. Runtime code is pure Zig.
2. No third-party C/C++ runtime dependency is allowed.
3. All code is licensed under Apache-2.0 OR MIT.
4. Protocol cores must remain sans-I/O unless an adapter explicitly wraps them.
5. Every public library must have tests, documentation, a changelog and
   explicit provenance.
6. Base cryptographic primitives use `std.crypto`; see ADR 0008.
7. Public package naming and dependencies follow ADR 0006.
8. Versions remain `0.x.y` and releases follow ADR 0007 and ADR 0009.

## Development checks

Run these before submitting changes:

```bash
zig fmt --check apps libs tests scripts packages build.zig
zig run scripts/check_repository.zig -- pre-commit
zig run scripts/check_repository.zig -- typos
zig run scripts/check_repository.zig -- structure
zig run scripts/check_repository.zig -- deny
zig run scripts/check_packages.zig -- --fmt
zig run scripts/check_packages.zig -- --list
zig run scripts/check_packages.zig -- --test
zig run scripts/check_packages.zig -- --build
zig run scripts/check_packages.zig -- --cross
zig test scripts/check_repository.zig
zig test scripts/check_packages.zig
zig build test
zig build
./scripts/check_pure_zig.sh
```

Optional local pre-commit setup:

```bash
pre-commit install
pre-commit run --all-files
```

The local hooks invoke repository-owned Zig checks and never download remote
pre-commit hook repositories.

## Package contributions

- Public packages use `packages/rivulet-<name>/`, with Zig symbol
  `.rivulet_<name>` and module name `rivulet_<name>`.
- Do not use `-wire`, `wire`, `codec` or `core` as public package name
  components.
- Pure protocol packages may depend on the Zig standard library and approved
  pure protocol packages only.
- Release package manifests forbid `.path`, Git and submodule dependencies.
  Dependencies use an approved URL plus fixed hash in `policy/deny.toml`.
- Empty package directories are not created. A package is added only with its
  implementation, manifest, README, CHANGELOG, license, NOTICE and provenance
  files.
- Required package checks cover Linux/macOS tests and Windows cross-builds.
  `x86_64-freebsd` is an optional manual portability target.

## Version and release discipline

- Shared packages stay in `0.x.y`; do not propose or publish `1.0.0` without a
  separate explicit governance decision.
- Development manifests may use `0.0.0-dev`.
- Publishable versions start at `0.1.0-rc.1` or `0.1.0`.
- Do not create release tags or GitHub Releases without explicit maintainer
  instruction.
- Never reuse, move or overwrite published tags, version numbers or assets.
- Formal assets are built only by the clean GitHub Actions release workflow.
  Local work is limited to tests, dry-runs, pre-commit checks and signed tag
  creation where authorized.
- The release workflow is triggered only by `rivulet-<name>-v<version>` tags.
  `workflow_dispatch` is dry-run only.
- Draft creation and final publication require protected environment approval
  through `package-release`.

## Commit discipline

Use focused commits. Each commit should compile and pass the relevant checks.
For protocol work, include parser, writer, malformed-input, state-machine and
interoperability evidence.

## Dependency policy

New dependencies must be:

- MIT, Apache-2.0 or ISC;
- pure Zig;
- explicitly approved in `policy/deny.toml` by URL and fixed hash;
- testable locally;
- replaceable behind a Rivulet interface;
- recorded in `THIRD_PARTY_NOTICES.md`.

GPL and AGPL code must not be copied into Rivulet. Third-party cryptographic
libraries are not approved; use `std.crypto` per ADR 0008.
