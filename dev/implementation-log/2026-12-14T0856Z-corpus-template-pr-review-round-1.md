# Corpus template PR review, round 1

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template` (PR #377)
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md` (test-suite audit, infra area, corpus template unit)

## What changed

Round 1 of the PR review was done by the Codex collaborator, in `codex-collab` session `cvert-testaudit-infra`, turn 9. It found the PR mergeable with no blocking items and raised six smaller points. All six are applied:

- **`corpus.go`, `build` comment.** It now states the real cleanup guarantee. The database is dropped on any failure after `CREATE DATABASE` succeeds. After a failed `CREATE DATABASE` nothing is dropped, because the error may mean the name already exists. A database created just before a lost connection goes away with the container, and the cached error keeps it from being used.
- **`TestNewCorpusDB_SiblingClonesAreIdentical`.** It also requires both clones to have the same table set. Before, an extra table in clone B would have passed.
- **The EPSS log line.** It now says how many CVEs have scores, not how many scores were applied. A repeated seed can apply none.
- **`TestSeedCorpus` comment.** It now limits the "fails only on" statement to the completeness checks.
- **`templateDBName` comment.** It now names both users: `NewTestDB` and corpus preparation.
- **`TestSeedCorpusCore_FailsOnEmptyFeed`.** Its fake feed has a distinctive name, `feed-without-patches`. Before, a generic "empty" error would have passed.
- **The PR body.** It now says `TestProductMatch_SeededCorpus` moves to the template, as the alert plan records.

## Quality checks

- `TestSeedCorpusCore_FailsOnEmptyFeed`, `TestNewCorpusDB_SiblingClonesAreIdentical` and `TestSeedCorpus` pass: 3 cases (`20261214T085508Z-infra-u3-r1.jsonl` under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`).
- `golangci-lint run ./internal/testutil/...` reports 0 issues.
