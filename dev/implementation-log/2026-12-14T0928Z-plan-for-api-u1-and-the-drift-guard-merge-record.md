# Plan for API-U1 and the drift guard merge record

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u1-corpus-template-plan.md` | Five phases. (1) The four `cves_test.go` corpus and NVD golden tests run in parallel. (2) `TestCVEs_KEVFieldsOnSeededCorpus` moves to `testutil.NewCorpusDB`. (3) `TestCheckIntegration_GoldenCorpusNoCursors` gains an assertion that the corpus was consulted; the orchestrator authorized it after the review found that the test passes on an empty database. (4) The two check-integration golden tests move to `NewCorpusDB` through a `newSecurityFixtureOn` wrapper, as the last code commit, touching `openapi_security_test.go` only above line 160. (5) Lint and PR. `TestGetCVEFixStatus_SeededCorpus` stays on `SeedCorpus`. Phase 1 is claimed. |
| `dev/plans/2026-12-14-test-audit-api-drift-guard-plan.md` | Marked shipped: PR #383 merged at `657b9d52` after CI passed every job on head `08d11f93`. |

## Key decisions

- Plan review: two Astra rounds (turns 12 and 13). Round 1 corrected the empty-database break expectation, undoing breaks with the Edit tool instead of `git checkout`, a database-only timing control, a self-contained selection, and before-runs on the committed preceding tree instead of short-path worktrees. Round 2 found only wording. Phase 3 was added afterwards on the orchestrator's instruction and goes to the PR review.

## Quality checks

- Docs only.
