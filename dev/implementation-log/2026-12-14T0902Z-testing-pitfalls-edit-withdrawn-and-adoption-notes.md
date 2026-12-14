# Testing-pitfalls edit withdrawn; NewCorpusDB adoption notes

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template` (PR #377)
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 5 (test-suite audit, infra area, corpus template unit)

## What changed

- **The testing-pitfalls edit is withdrawn.** `dev/testing-pitfalls.md` is restored from `origin/dev`, so the edit that `dev/implementation-log/2026-12-14T0850Z-seedcorpus-cost-line-in-testing-pitfalls.md` describes is no longer in this PR. The orchestrator asked for this because another campaign session, the fan-out-per-event work, holds the file, and a campaign PR may edit only its lines that name a test. The exact sentence waits in `docs/handoffs/2026-12-14-test-audit-infra-handoff.md` ("Ready to dispatch"), to be applied after that session's PR merges.
- **The plan's Phase 5 gains "Adopting `NewCorpusDB`".**
  - The first call in a binary pays the full seed once, including the real limiter waits. That is about 14 s on a quiet host.
  - Clock-written columns hold the template's preparation time. Of the existing corpus callers, only `internal/api` `TestGetCVEFixStatus_SeededCorpus` asserts one against its own start. It requires `fixed_at` to be after `start - 1h`, which on a clone still holds but proves less.
  - The other corpus callers compare fixture dates or a fixed clock, or set the timestamps themselves.
- **The plan's Deviations and Discoveries are updated, and so are the handoff and the PR body.** The PR body's cleanup promise is now qualified to match the `build` comment. This was the one item PR review round 2 (turn 10) left.

## Quality checks

The changes are docs only, plus a file restored to `dev`'s copy, so no tests ran. `git diff origin/dev -- dev/testing-pitfalls.md` is empty.
