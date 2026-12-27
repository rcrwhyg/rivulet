# ADR 0010: Lifecycle registry and phase closeout governance

## Status

Accepted

## Context

Phase work, deferred protocol features, package names, verification
obligations and external-tool checks were distributed across project status
documents, README content, ADRs and code comments. That can make an
intentionally deferred or blocked item disappear between conversations. The
project needs one machine-checked lifecycle source of truth that covers every
phase, every approved package name, every Phase 5 closeout obligation and
every known deferred item.

## Decision

1. `docs/governance/lifecycle.json` is the machine-readable lifecycle source of
   truth. Every phase (`phase-0` through `phase-7`) must exist.
2. Every approved package name in `policy/deny.toml` must have exactly one
   package item in the registry. Existing package directories and approved but
   uncreated package names are checked for consistency.
3. Every capability, verification obligation, risk, release gate and accepted
   decision must have a stable ID, owner, decision reference, schedule, target
   gate, summary and non-empty exit criteria.
4. Allowed statuses are:

   | Status | Meaning |
   | --- | --- |
   | `proposed` | Idea recorded but not accepted |
   | `accepted` | Decision accepted, not yet scheduled |
   | `scheduled` | Assigned to a target phase/gate |
   | `in_progress` | Active work with a concrete target gate |
   | `implemented` | Code/tests exist, but required verification is incomplete |
   | `verified` | Required evidence and exit criteria are satisfied |
   | `closed` | A finite milestone/decision is verified and no longer active |
   | `deferred` | Explicitly out of current gate; must have target and trigger |
   | `blocked` | Cannot progress on an external dependency; must have trigger |
   | `rejected` | Considered and rejected; retained for traceability |

5. `implemented`, `verified` and `closed` items must carry non-empty evidence.
   `deferred` and `blocked` items must carry a non-empty `review_trigger` and a
   target gate/schedule so they cannot be silently dropped.
6. Schedules use phase gates rather than unapproved date promises:
   `current`, `phase-5-closeout`, `phase-6`, `phase-7`, `trigger-only` or
   `maintenance`.
7. Dependencies must reference existing item IDs, must not self-reference and
   must be acyclic.
8. `scripts/check_lifecycle.zig` validates the registry, cross-checks
   `policy/deny.toml` and `packages/`, and enforces anchor obligations for
   Phase 5 DoD and the accepted 2026-12-08 closeout decisions. The checker runs
   in pre-commit and GitHub CI and has built-in self-tests.
9. Phase closeout and release review require reviewing every `deferred`,
   `blocked`, `in_progress` and `scheduled` item in the registry. An item can
   move out of a gate only with an explicit recorded decision and updated
   schedule/trigger.
10. `docs/governance/project-lifecycle.md` is the human-readable guide and
    `docs/governance/phase-5-closeout.md` records the accepted Phase 5
    closeout scope and deferrals.

## Consequences

- Approved package names and known deferred work cannot disappear through
  omission.
- Phase closeout claims must point to evidence rather than conversational
  memory.
- External-tool validation and privileged-test gaps remain visible as
  `blocked` or `deferred` instead of being reported as passed.
- Calendar estimates can be added later without changing item identity or
  lifecycle status semantics.
