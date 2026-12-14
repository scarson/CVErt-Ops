# Plan for the corpus-seeded API tests in parallel

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-corpus-parallel-plan.md` | One-phase plan: `t.Parallel()` on the three corpus-seeded tests of `internal/api` that only `SeedCorpus`'s former `t.Setenv` kept serial, with the evidence the campaign requires (before and after runs, case set, one `--count 3 --race` run, lint). Records the results and the change commit `29762bc2`. |

## Key decisions

- The plan review is recorded as skipped: the orchestrator ruled that this change needs no separate plan round, and Astra reviews the plan with the PR.
- `cves_test.go`'s corpus-seeded tests are held by the REST contract follow-ups PR and left out.

## Quality checks

- Docs only. The checks for `29762bc2` are in its own entry.
