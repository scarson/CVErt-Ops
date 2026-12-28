# Corpus clones match a direct seed

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template`
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 4 Task 4.1 (test-suite audit, infra area, corpus template unit)

## What was built

`internal/testutil/corpus_test.go` (`package testutil_test`) holds two tests.

`TestNewCorpusDB_MatchesSeedCorpus` builds database A with `NewTestDB` and `SeedCorpus`, and database B with `NewCorpusDB`. Then it checks:
1. A and B have the same set of base tables.
2. The generated-column list matches the catalog:
   - Every listed column exists.
   - Each table that has a listed column or holds rows has exactly the listed columns with a `now()` or `gen_random_uuid()` default. Two columns are exceptions because they are clock-written with no default: `cves.date_match_inputs_changed` and `cves.date_epss_updated`.
   - `epss_staging` is empty after the seed but is still checked.
3. Every table's rows are equal. They are compared as sorted jsonb text built in PostgreSQL. Each generated column is reduced to whether it is NULL, and a table with no generated column is compared as plain `to_jsonb(t)::text`.
4. `feed_sync_state` and `feed_fetch_log` are empty in the clone.

`TestNewCorpusDB_SiblingClonesAreIdentical` compares two clones with no normalization.

## Decisions

- **The generated-column list is in the test.** Each entry cites the migration it comes from, and the catalog check fails when a new clock or random default appears.
- **`epss_staging.as_of_date` is compared exactly.** It comes from the fixture header.
- **The empty-array case.** A table with nothing to normalize uses the plain query, because an empty `text[]` parameter can encode as NULL, and `jsonb - NULL` is NULL.

## Quality checks

- Green: 2 cases (`20261214T084346Z-infra-u3-p4-1.jsonl`), and again after a helper extraction for gosec G104 (`20261214T084550Z-infra-u3-p4-1b.jsonl`).
- Break test (`20261214T084417Z-infra-u3-p4-break.jsonl`): in the template path, after validation, the smallest scored CVE's `epss_score` was set to NULL. The test failed with `cves: row 4 differs` (CVE-2014-4959, `"epss_score": 0.03115` in the direct seed against `null` in the clone). The file was restored with `git checkout`.
- `golangci-lint run ./internal/testutil/...`: 0 issues. One inline `//nolint:gosec` (G201) marks the table name as catalog-sourced and sanitized.
