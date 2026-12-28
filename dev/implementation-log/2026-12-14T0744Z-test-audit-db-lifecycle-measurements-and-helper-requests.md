# Test audit: database lifecycle measurements and helper requests

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-infra-followup`
> **Follows:** `2026-12-14T0705Z-test-audit-inventory-for-testutil-ci-and-shared-helpers.md` (the infra inventory, PR #339)

## What was built

| File | Change |
|---|---|
| `dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` | results of five instrumented runs: per-binary phases, per-call clone, pools, first connections and drop under both clone strategies, corpus database size and clone cost, a seed split into fetch and ingest per feed; new finding INFRA-29 (`FILE_COPY` clones) |
| `dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` | new section 7: verdict, proposed API and build cost for each helper the `internal/api` and `alert-notify` inventories requested; fix units reordered so the no-`t.Setenv` change and the corpus template come first |
| `dev/test-suite-audits/2026-12-14/inventory-ci.md` | the api inventory's shard projection, a controlled `-parallel` experiment, and why `AUTOMEMLIMIT` does not belong in `ci.yml` |
| `dev/test-suite-audits/2026-12-14/inventory-seedcorpus.md` | alert adoption default lowered to four callers, saving estimates tied to the measurements |

## Key findings

- **Container startup is the per-binary cost:** 4.1 to 9.3 s, against 1.1 to 2.2 s for the template migration and 0.03 to 0.06 s for the owner sweep.
- **With 12 tests starting together, `FILE_COPY` clones were 2.3 and 3.8 times faster** than the default `WAL_LOG` in two runs in opposite orders; serially, `WAL_LOG` is faster. Recorded as an experiment, not a change.
- **A corpus clone costs about 0.02 s more than an empty clone** (16.9 MB against 11.3 MB), serially; concurrent corpus clones were not measured.
- **The same seed took 17.1 s and then 48.0 s** in one binary, with even fixture fetches slower the second time: seeds are sensitive to host load.
- **Helper APIs:** `NewCorpusDB(t)`, with fixtures taking a database instead of an option; `SharedSMTP` with mailboxes unique by Inbucket local part; `MockOIDC` options with keys independent by default; `IngestCVEs`, `ApplyEPSSScores` and `SetModifiedCanonical` as three separate operations.

## Gotchas discovered

- The real EPSS `Apply` skips rows whose ID is not a canonical CVE ID with only a warning, so a test helper that routes scores through it must check that every score was stored; `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap` uses IDs such as `CVE-EPSSCAP-000001`.
- Inbucket names a mailbox by an address's local part, so per-test mailboxes must differ in the local part.
- A deferred timer at the top of `startCluster` includes `prepare`, so the container figure is the deferred total minus the migration.

## Quality checks

- Five measurement runs through `test-targeted go --db yes`, all PASS, logs under `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\infra\`. The instrumentation was removed with `git checkout -- internal/testutil` and never committed.
- Reviewed by the Astra collaborator (`codex-collab` session `cvert-testaudit-infra`, turn 3); all twelve findings applied.
- Full suite: not run (documents only).
