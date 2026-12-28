# Shared SMTP sink PR review, round 2

**Date:** 2026-12-14
**Branch:** `claude/test-audit-smtp-sink` (PR #389)
**Plan:** `dev/plans/2026-12-14-shared-smtp-sink-plan.md` (test-suite audit, infra area, shared SMTP sink unit)

## What changed

Round 2 of the PR review (Astra, `codex-collab` session `cvert-testaudit-infra`, turn 15) found all six round-1 findings resolved, with the verdict "Mergeable". It made two non-blocking observations about `TestStartSMTP_RemovesContainerThatFailsToStart`, and both are applied:

- **Label check.** It now also requires each expected label value to be non-empty. If `ownerLabels()` ever omitted a key, the missing expected value and the missing actual value would otherwise compare equal.
- **Cleanup order.** The cleanup that shows the captured testcontainers output on failure is now registered before the emergency removal. Cleanups run last-in first-out, so it runs last and covers a failed removal too.

## Quality checks

- `TestStartSMTP_RemovesContainerThatFailsToStart` passes: 1 case (`20261214T093000Z-infra-smtp-r2.jsonl` under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
