# Contributing to Rivulet

## Non-negotiable rules

1. Zig is the preferred implementation language; approved cross-platform
   dependencies, including C libraries, are allowed under ADR 0013.
2. Every external dependency requires fixed source, cross-platform support,
   license validation and deny-policy approval; static linkage is preferred.
3. All code is licensed under Apache-2.0 OR MIT.
4. Protocol cores must remain sans-I/O unless an adapter explicitly wraps them.
5. Every public library must have tests, documentation, a changelog and
   explicit provenance.
6. Cryptographic and TLS primitives prefer `std.crypto` and the Zig ecosystem;
   approved C libraries require security review under ADR 0008 and ADR 0013.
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
```

Optional local pre-commit setup:

```bash
pre-commit install
pre-commit run --all-files
```

The local hooks invoke repository-owned Zig checks and never download remote
pre-commit hook repositories.

## Pull request workflow

1. Create a focused topic branch from `main`.
2. Sign commits with an SSH key registered on GitHub as a signing key.
3. Run the local checks above and open a pull request against `main`.
4. Wait for the three required PR CI checks: `linux-core`,
   `package-test-linux`, and `package-cross-windows`. macOS validation runs in
   the separate `macos.yml` workflow on a daily schedule, `workflow_dispatch`,
   or when the `needs-macos` label is applied; it is required by the release
   workflow before draft creation.
5. The repository owner reviews external contributions and retains final
   merge authority. The owner merges with squash or rebase; merge commits are
   disabled for `main`.

Maintainers updating an approved third-party action such as
`mlugg/setup-zig` must update the repository selected-actions allowlist to the
new full commit SHA before merging the workflow update.

## Commit and tag signing

Commits and release tags must be signed with an SSH key registered on GitHub.
Configure signing for a local clone:

```bash
git config --local gpg.format ssh
git config --local user.signingkey ~/.ssh/<your-signing-key>.pub
git config --local commit.gpgsign true
git config --local tag.gpgsign true
```

Never commit a private signing key. Add only the public key to GitHub.

## Package contributions

- Public packages use `packages/rivulet-<name>/`, with Zig symbol
  `.rivulet_<name>` and module name `rivulet_<name>`.
- Do not use `-wire`, `wire`, `codec` or `core` as public package name
  components.
- Rivulet protocol packages may depend on the Zig standard library, approved
  Rivulet protocol packages, and approved external dependencies under
  ADR 0013.
- Release package manifests forbid `.path`, Git and submodule dependencies.
  Dependencies use an approved URL plus fixed hash in `policy/deny.toml`.
- Empty package directories are not created. A package is added only with its
  implementation, manifest, README, CHANGELOG, license, NOTICE and provenance
  files.
- Package validation covers Linux and macOS tests and Windows cross-builds.
  macOS runs in the separate macOS workflow and is required before release.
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
  through `package-release`. The repository owner may approve their own
  deployment and retains final release authority.

## Commit discipline

Use focused commits. Each commit should compile and pass the relevant checks.
For protocol work, include parser, writer, malformed-input, state-machine and
interoperability evidence.

## Dependency policy

Prefer existing Rivulet code, the Zig standard library and maintained Zig
ecosystem packages. When they do not meet a concrete requirement, an approved
cross-platform C library is a valid candidate. Every external dependency must:

- be pinned to an approved URL and fixed package/content hash;
- build on the required shared-package platforms (`linux`, `macos`, `windows`);
- prefer static linkage; dynamic linkage requires an explicit
  `linkage_exception`;
- pass the license checks in `policy/deny.toml`: allowed SPDX identifiers,
  no denied licenses, and a review reference for weak-copyleft identifiers;
- include a checked-in license text under `licenses/third-party/` with a
  matching SHA-256 recorded in `policy/deny.toml`;
- be listed in `THIRD_PARTY_NOTICES.md`, and in the consuming package's
  `NOTICE` and `PROVENANCE.md`;
- be testable locally and replaceable behind a Rivulet-owned interface.

GPL, AGPL, SSPL and BUSL dependencies are denied by default. Crypto/TLS
dependencies follow the order in ADR 0008 and ADR 0013: `std.crypto` first,
Zig ecosystem second, approved C library third; they must be marked
`category = "crypto_tls"` and carry a security review record.

Run `zig run scripts/check_repository.zig -- deny` to validate dependency,
license, native-source and platform policy. The legacy
`./scripts/check_pure_zig.sh` entry point delegates to this deny audit.
