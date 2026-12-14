# Classify the store and merge SeedCorpus callers

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-store-data-86fe3f` (PR #341)

## What was built

| Item | Files | Description |
|---|---|---|
| `SeedCorpus` caller classification | `dev/test-suite-audits/2026-12-14/inventory-internal-store.md` section 1.2, `inventory-internal-merge.md` section 1.2 | Per caller: what it asserts, whether it writes CVE data after the seed, and whether it needs the seeded template, targeted CVEs or direct ingestion, in the format of the `internal/alert` inventory |
| Direct-test scope | `inventory-internal-store.md` section 6 | Records the orchestrator's decision to add direct store tests for nine filtered, paginated or lockout methods first, and lists the 25 other API-19 methods left for a later pass |

## Key decisions

- **The three `internal/store` callers go to the seeded template, not to targeted CVEs.** Two read data only the full pipeline produces (an EPSS score applied after the merge; a KEV flag joined with a package row from another feed), and the third asserts over every visible corpus CVE.
- **The two `internal/merge` callers keep direct ingestion by default.** Both assert what the merge pipeline stores over the whole corpus. A template built in the same binary by the same `SeedCorpus` would run the same code; whether they may read a clone is left to the orchestrator.

## Quality checks

- Docs-only change. No build, lint or test run.
