# ADR 0009: GitHub CI/CD, repository rules and supply-chain policy

## Status

Accepted; amended by ADR 0013.

CI amendment: PR-required grouped contexts are `linux-core`,
`package-test-linux`, and `package-cross-windows`. macOS validation runs in
`macos.yml` on schedule, manual dispatch, or the `needs-macos` pull-request
label, and the release workflow runs `macos-verify` for the tagged commit before
draft creation.

## Context

Shared packages are consumed outside the Rivulet server and will eventually be
built and published from GitHub Actions. Floating action tags, broad workflow
tokens, mutable tags or local manual uploads would weaken provenance and make
release incidents difficult to audit.

## Decision

1. GitHub Actions used by Rivulet workflows are pinned to verified full
   commit SHAs. Floating tags such as `@v4` are forbidden in workflow `uses:`
   declarations; comments may record the reviewed upstream tag.
2. Workflow permissions default to `contents: read`. Pull-request workflows
   never use `pull_request_target`. Only protected release jobs receive the
   minimum required `contents: write`, and only inside the protected
   `package-release` GitHub Environment.
3. `main` is protected against force pushes and deletion and requires pull
   requests, passing CI checks and signed commits. The repository owner
   retains final merge authority and pull-request bypass permission; blocking
   approval counts are not enforced on a single-owner repository. Tag creation
   and updates are governed by a Tag Ruleset restricted to the repository
   owner, with signed annotated tags enforced.
4. GitHub Actions are restricted to approved actions and GitHub-owned
   actions; default token permissions are read-only. Dependabot monitors
   GitHub Actions updates.
5. Continuous integration runs:
   - `zig fmt --check`;
   - pre-commit-equivalent repository hygiene checks;
   - typos checks;
   - structure and naming audit;
   - dependency, license, native-source and package-content deny audit;
   - root Linux/macOS tests and builds;
   - existing Linux cross-target builds;
   - independent test/build checks for every discovered package, including
     Linux/macOS validation and `x86_64-windows-gnu` cross-compilation.
   The product application is not forced into Windows or other non-product
   platform matrices; those cross-target checks apply to shared packages.
   `x86_64-freebsd` remains an optional manual portability target and is not a
   required CI check.
   While shared packages live in one monorepo, CI may group related checks
   into fewer jobs to stay within GitHub-hosted runner concurrency limits;
   every package must still run independently.
6. Package dependency deny policy rejects:
   - `.path`, Git and submodule dependencies in release packages;
   - dependencies not listed as approved URL plus fixed hash entries;
   - workspace dependencies outside approved Rivulet protocol packages;
   - external dependencies without an approved ADR 0013 record covering
     required platforms, static linkage or an explicit linkage exception;
   - missing, invalid, denied or unreviewed SPDX license expressions;
   - missing or mismatched third-party license files, SHA-256 hashes,
     `THIRD_PARTY_NOTICES.md` entries or package NOTICE/provenance records;
   - unapproved C/C++/assembly sources, prebuilt binaries or dynamic
     libraries;
   - crypto/TLS dependencies without a `crypto_tls` category and security
     review reference;
   - packages missing Rivulet license, NOTICE, provenance or required
     allowlisted content.
7. Formal releases are built only from clean tagged checkouts. The release
   workflow verifies tag/manifest/CHANGELOG agreement, zero major version,
   protected-main ancestry, passed CI, dependency and license policy, and
   package content before creating a draft release.
8. Draft creation and final publication are separated by approval in the
   protected `package-release` environment. The repository owner is the
   primary release reviewer and may approve their own deployment; additional
   reviewers may be delegated while the owner retains final release authority.
   Release assets are never overwritten. Automation publishes `SHA256SUMS`,
   the Zig package hash and `release-manifest.json`, and runs a clean-consumer
   URL-plus-hash smoke test before publication.
9. Repository settings that cannot be enforced solely by repository files are
   documented in `docs/governance/github-repository-rules.md`.

## Consequences

- Workflow updates require explicit SHA review rather than trusting movable
  action tags.
- The deny audit is the single source of truth for dependency approval,
  license compliance, platform coverage, linkage preference and native-source
  boundaries.
- Release provenance ties a published archive to a protected commit, passed
  CI, package policy and human approval.
- Repository maintainers must configure branch protection, Tag Rulesets,
  Actions permissions and the `package-release` environment outside the git
  tree.
