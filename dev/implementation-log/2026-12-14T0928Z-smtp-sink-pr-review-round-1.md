# Shared SMTP sink PR review, round 1

**Date:** 2026-12-14
**Branch:** `claude/test-audit-smtp-sink` (PR #389)
**Plan:** `dev/plans/2026-12-14-shared-smtp-sink-plan.md` (test-suite audit, infra area, shared SMTP sink unit)

## What changed

Round 1 of the PR review (Astra, `codex-collab` session `cvert-testaudit-infra`, turn 14) found one blocking item and five smaller ones. All six are applied:

- **Blocking.** The failed-start test's emergency cleanup removed the leaked container with `Force` only. That leaves the image's anonymous `/config` and `/storage` volumes behind, because Docker keeps volumes by default. It now passes `RemoveVolumes: true` as well, as `Terminate` and the owner sweep already do.
- **Exact labels.** The failed-start test compares the container's labels with exact values: the marker it passed, and this process's own owner labels from `ownerLabels()`. Before, any non-empty value passed.
- **Mailbox name in every error.** `waitForMessages` wraps a read error that is not caused by the deadline with the mailbox name. For example, truncated JSON now reports which mailbox failed.
- **Captured readiness failure.** The deliberately failed start runs with its own `testcontainers.WithLogger`, a capturing logger. Before, its output landed in the shared log under unrelated tests. The test asserts that the readiness failure was reported, and shows the captured output only if it fails.
- **Runner error message.** `checkRunner`'s error now names `NewTestDB`, `NewCorpusDB` and `SharedSMTP`, and says `Run` terminates the shared Postgres and SMTP containers. `TestSharedSMTPInfo_RequiresRun` requires the message to name `SharedSMTP`.
- **Comment wording.**
  - `SharedSMTP`'s comment now says what keeps tests apart (separate mailboxes), instead of telling the reader what to do.
  - `ListMessages`'s comment describes it as a single snapshot.
  - `sendTestMail`'s comment no longer reads "to to".

## Quality checks

- The 7 affected tests pass: 9 cases (`20261214T092740Z-infra-smtp-r1.jsonl`, under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`).
- That log has no line containing the readiness failure's text, so the expected failure output no longer reaches other tests.
- `golangci-lint run ./internal/testutil/...`: 0 issues.
