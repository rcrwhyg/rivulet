# GitHub repository and release settings

This document records repository settings that cannot be enforced by files in
the git tree. A repository administrator must apply and periodically review
these settings in GitHub.

## Branch protection for `main`

- Protect `main` and block force pushes and deletion.
- Require pull requests for all changes to `main`; direct pushes are not part
  of the normal workflow.
- Keep the repository owner as the final merge authority and designated
  pull-request bypass actor. Required approvals and code-owner approval are
  not enforced while the project has a single owner, so review requirements
  cannot block the owner. Reviews remain welcome for external contributions.
- Require branches to be up to date before merging.
- Require PR status checks from the CI workflow before merging, including:
  - formatting;
  - pre-commit equivalent checks;
  - typos;
  - package structure audit;
  - license, dependency and native-source deny audit;
  - root Linux tests and builds;
  - existing Linux root cross-target builds;
  - independent package formatting, tests and builds on Linux;
  - independent package Windows cross-builds.
- Require the three grouped PR job contexts: `linux-core`,
  `package-test-linux`, and `package-cross-windows`.
- macOS remains a supported platform and is validated by the separate
  `macos.yml` workflow on a daily schedule, `workflow_dispatch`, or when the
  `needs-macos` label is applied to a pull request. Shared macOS runner
  capacity must not block normal PR review.
- The release workflow runs a macOS validation job for the tagged commit and
  requires it to pass before draft creation and publication approval.
- While shared packages live in one monorepo, PR CI groups checks to stay
  within GitHub-hosted runner concurrency limits. `scripts/check_packages.zig`
  must still execute every discovered package independently in its own
  directory. Revisit the grouping when packages move to standalone
  repositories.
- FreeBSD is not a required product platform. `x86_64-freebsd` remains
  available as an optional manual portability target through
  `scripts/check_packages.zig -- --target x86_64-freebsd` and is not a
  required CI context.
- Require linear history and signed commits.
- Restrict bypass permissions to the repository owner.

## Tag Ruleset for package releases

- Create a Tag Ruleset matching `rivulet-*-v*`.
- Restrict tag creation to designated maintainers.
- Block tag updates and deletions after creation.
- Require annotated tags and signed tags where GitHub supports the rule.
- Do not allow a tag to be moved to a different commit after publication.
- Treat a published package tag as immutable; corrections require a new
  version.

## Actions permissions

- Set the default `GITHUB_TOKEN` permission to read-only.
- Disable "Allow all actions"; allow only reviewed GitHub-owned actions and the
  explicitly approved Zig setup action pinned by full commit SHA in workflows.
- Keep `pull_request_target` forbidden.
- Require Dependabot alerts and security updates for Actions dependencies.
- Re-run CI when a pinned action SHA changes and update the version comment in
  the same review.
- When an approved third-party action SHA changes, update the repository
  selected-actions allowlist to the same full SHA before merging the workflow
  update.
- Do not store long-lived repository release credentials as workflow secrets
  when the scoped `GITHUB_TOKEN` is sufficient.

### Verified action pins

The initial workflow pins were resolved from the official GitHub repositories
on 2026-12-08:

| Action | Reviewed tag | Pinned commit |
| --- | --- | --- |
| `actions/checkout` | `v4` | `11d5960a326750d5838078e36cf38b85af677262` |
| `mlugg/setup-zig` | `v2.2.1` | `d1434d08867e3ee9daa34448df10607b98908d29` |

Any future update must verify the upstream tag from official repository data,
pin the complete commit SHA, keep the reviewed tag comment and pass full CI.

## Protected release environment

- Create an Environment named `package-release`.
- Require manual approval in the `package-release` environment.
- Keep the repository owner as the primary release reviewer. The owner may
  approve their own deployment; additional reviewers may be delegated while
  the owner retains final release authority.
- Restrict deployment branches and tags to protected `main` and
  `rivulet-*-v*` tags.
- Disable administrator bypass where possible.
- Use the environment for both draft creation and final publication approval so
  a reviewer can inspect the generated draft and assets before publication.

## Release immutability

- Release immutability is enabled for the repository.
- Never edit or overwrite uploaded release assets.
- Never reuse, move or delete a published version tag.
- The release workflow uploads `SHA256SUMS`,
  `release-manifest.json` and the package archive without clobber mode.
- `workflow_dispatch` is dry-run only. Formal publication is triggered only by
  a strict `rivulet-<package>-v<version>` tag after CI passes and protected
  environment approval is granted.

## Verification checklist

After changing repository settings, verify:

1. A direct push to `main` is rejected.
2. A failing CI run blocks merge.
3. A non-maintainer cannot create or update a `rivulet-*-v*` tag.
4. `workflow_dispatch` in the release workflow runs dry-run validation and
   cannot publish.
5. A tag run stops at the `package-release` environment approval gate.
6. A published release cannot have assets overwritten by a rerun.
7. A PR CI run produces the three grouped contexts above; `macos.yml`
   produces one macOS job on schedule, manual, or label triggers, and a release
   tag run executes `macos-verify` before draft creation.
8. A commit signed with the registered SSH key is shown as Verified on GitHub.
9. The repository owner can merge a green pull request and approve a
   `package-release` deployment without another maintainer.
