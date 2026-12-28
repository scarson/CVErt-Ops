# Store-level TestDB helpers PR review, round 1

**Date:** 2026-12-14
**Branch:** `claude/test-audit-store-helpers` (PR #413)
**Plan:** `dev/plans/2026-12-14-store-testdb-helpers-plan.md` (test-suite audit, infra area, D8 unit 7)

## What changed

Round 1 of the PR review (Astra, `codex-collab` session `cvert-testaudit-infra`, turn 23) gave the verdict "Mergeable" and raised four points. All four are applied:

- **`TestMustIngest_StoresTheCVE` uses a hand-built GHSA patch whose advisory ID (`GHSA-test-must-ingest`) differs from its CVE ID.** With the NVD patch, the two IDs were equal. A helper that lost the advisory ID would still have passed, because the merge stores the CVE ID in its place.
- **The membership test checks for nil apart from the role value.** It now prints the role itself, not a pointer, when the role is wrong.
- **`MustCreateOrgMember`'s comment now states what happens to an existing member.** The member keeps the current role, because `CreateOrgMember` inserts with `ON CONFLICT DO NOTHING`.
- **The plan's Overall line now matches its table.**

## Quality checks

- The two changed tests pass: 2 cases (`20261214T103147Z-infra-u7-r1.jsonl`).
- A break test follows this commit: `MustIngest` clearing `SourceID`.
- `golangci-lint run ./internal/testutil/...`: 0 issues.
