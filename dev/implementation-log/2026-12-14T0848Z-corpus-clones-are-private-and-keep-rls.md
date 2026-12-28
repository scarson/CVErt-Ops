# Corpus clones are private and keep RLS

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template`
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 4 Task 4.2 (test-suite audit, infra area, corpus template unit)

## What was built

Two tests in `internal/testutil/corpus_test.go`.

`TestNewCorpusDB_ClonesArePrivate`:
- Clone A gets three writes, each checked to change exactly one row and to read back:
  - the smallest CVE's description;
  - the smallest scored CVE's `epss_score`, compared as text;
  - the smallest reference's URL.
- A also gets one organization.
- Sibling clone B keeps the original values, read before and after A's writes, and has no organization.
- Clone C, made after the writes, also has the originals and no organization. This shows the template stayed clean without connecting to it.
- A plain `NewTestDB` has no CVEs.

`TestNewCorpusDB_AppRoleReadsCorpusAndRLSHolds`:
- The superuser and app-role stores of one clone report the same `current_database()`, and the app store connects as `cvert_ops_app`.
- The app role reads all 71 CVEs, because the corpus is global.
- After the superuser creates an org and a watchlist:
  - the superuser counts 1 watchlist;
  - the app role's raw count with no `app.org_id` is 0, because RLS fails closed;
  - `AppStore.GetWatchlist` in the org's scope returns the watchlist.

## Review of Phase 4

Each Phase 4 test was checked against three wrong results from `NewCorpusDB`:
- The sealed template itself: connecting is refused with SQLSTATE 55000.
- A shared clone: the privacy test fails.
- A clone of the migrated template: the equivalence and RLS counts fail.

## Quality checks

- Green: 2 cases (`20261214T084726Z-infra-u3-p4-2.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
