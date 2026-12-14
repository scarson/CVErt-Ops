# Golden feed servers for NVD, MITRE, MSRC and Red Hat

**Date:** 2026-12-14
**Branch:** `claude/test-audit-golden-servers`
**Context:** test-suite audit of 2026-12-14, infra area. The orchestrator assigned this helper unit for `store-data`'s golden-test work (PR #436), inventory items SD-57 and H-7. The plan is `dev/plans/2026-12-14-golden-feed-servers-plan.md`, reviewed in two rounds.

## What was built

`internal/testutil/goldenfeedserver.go` adds `GoldenFeedServer`, which embeds `*httptest.Server`, and one constructor per feed: `NewNVDGoldenServer`, `NewMITREGoldenServer`, `NewMSRCGoldenServer` and `NewRedHatGoldenServer`. Each serves its feed's golden fixtures at the adapter's real paths.

A shared handler refuses and records three kinds of request:
- a non-GET method (405);
- a request carrying `apiKey` or `Authorization` (400). The header's value is never recorded;
- a request the feed has no fixture for (404).

The surface is only `Unexpected()`, `CheckAtCleanup(t)` and `Requests()`, the last kept for the NVD golden test's log, as the orchestrator limited it.

`seedcorpus.go`'s four fetchers use the unexported constructors. Through `fetchGoldenChecked`, each closes the server and returns the adapter's error joined with any refusal, so a seed that made an unexpected request fails. Other fetchers, the fixtures and the golden tests are unchanged.

## Decisions and gotchas

- **The routing is stricter than before, and checked against the adapters.** NVD and MITRE were served for any path, and MSRC and Red Hat by suffix. The adapters' real requests are now required, and the plan's "What the adapters request today" table lists them:
  - **NVD** stops paging on `totalResults` and its cursor clock, so a request past the last page is an anomaly and is recorded.
  - **MITRE** makes one GET of the cvelistV5 archive, the same one for incremental fetches.
  - **MSRC** serves exactly the paths `changes.csv` lists.
  - **Red Hat** requires `.json` and a `CVE-YYYY-NNNN` ID.
- **Recording happens before the response is written,** so a client holding its response can already see the record.
- **Deviation from the plan:** the record uses `r.URL.EscapedPath()`, not `r.URL.Path`. A probe such as `cve/..%2Fsecret.json` is then recorded as sent. Routing still decides on the decoded path.
- **A test robustness fix found by break 1.** The credential test called `Unexpected().Error()` without a nil check, so with recording broken it panicked and took the binary down. It now checks for nil first.

## Quality checks

All runs used the campaign runner, named tests only.
- **New tests:** 25 cases in 0.19 s, needing no Docker (`20261214T120049Z-infra-u10-new.jsonl`). Under `-race` with `TestSeedCorpus`: 26 cases, no data race (`20261214T120321Z-infra-u10-race.jsonl`).
- **Case sets:** `STATUS: SAME` for all four, compared with the before-runs:
  - the 20 testutil corpus tests, 34 cases (`20261214T120051Z-infra-u10-after-testutil.jsonl`);
  - three `internal/api` callers (`20261214T120115Z`);
  - four `internal/merge` callers (`20261214T120127Z`);
  - one `internal/alert` caller (`20261214T120136Z`).
- **Seeded corpus unchanged.** A temporary test, not committed, logged each table's row count and a 64-bit SHA-256 prefix of its normalized rows, in a fixed order. All 55 lines are identical before (`20261214T115236Z`) and after (`20261214T120143Z`); 11 tables have rows, `cves` 71.
- **Breaks,** none needing the network:
  1. **Refusals answered but not recorded:** 13 of 25 fail on "Unexpected() = nil" (`20261214T120304Z-infra-u10-break1b.jsonl`).
  2. **Credential check removed:** the four credential cases and their parent fail (`20261214T120224Z-infra-u10-break2.jsonl`).
  3. **MSRC and Red Hat suffix routing restored:** exactly the two strict-routing tests fail (`20261214T120306Z-infra-u10-break3.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
