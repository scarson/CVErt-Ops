# 2026-12-25 08:49Z — digest tests seed their CVEs through the merge

**Plan:** `dev/plans/2026-12-25-store-digest-cves-through-merge-plan.md`.

**What was built.** Only `internal/store/notification_delivery_test.go` changes.
- Five `TestDigestCVEs*` tests seed their CVEs with `TestDB.IngestCVEs`, which runs `merge.Ingest`. They used nine raw `INSERT INTO cves` statements.
- `TestDigestCVEs_TotalCountBeyondLimit` ingests its 503 CVEs the same way and gives them one shared time with `TestDB.SetModifiedCanonical`. It used 503 `SeedTestCVE` calls, which are raw SQL too.
- The local `countPendingDeliveries` is gone. Its two callers use `TestDB.CountPendingDeliveries`. The file's three `mustCreateAlertRule` and five `setOrgSuspended` calls also use the `TestDB` methods.

**Why.**
- Finding SD-13 and part of SD-6 in `dev/test-suite-audits/2026-12-14/inventory-internal-store.md`. Raw inserts bypass the merge's hash, child tables and search index (`dev/testing-pitfalls.md` section 7, test data must flow through production code paths). Speed was not the reason.

**Decisions.**
- **The status and severity tests ingest each value from a feed that sends it:** `Rejected` from NVD, `REJECTED` from MITRE, no status from KEV, and lowercase severity from a custom feed. The old comment named GHSA for lowercase, but its adapter uppercases severity (Astra turn 028). The merge stores both fields in the source's own case, so the tests still check mixed case.
- **CVE IDs are numeric now,** because `IngestCVEs` accepts only canonical IDs.
- **`TestDigestCVEs_ExcludesSentVersions` keeps `SeedTestCVE`.** It is not in SD-13.

**Evidence.**
- Case set: all 66 tests of the file (78 cases), `diff-cases` SAME, passing under `-race`. The eight tests of the first commit also pass under `-race -count 3`.
- Timing of `TestDigestCVEs_TotalCountBeyondLimit`, with `TestDigestCVEs_ExcludesSentVersions` as the control in the same run, before and after alternating:

  | Run | Before: test / control | After: test / control |
  |---|---|---|
  | 1 | 6.27 / 5.69 s | 7.82 / 6.86 s |
  | 2 | 5.40 / 4.87 s | 5.24 / 4.61 s |
  | 3 | 6.42 / 5.81 s | 6.92 / 6.09 s |

  The median rose by 0.65 s, from 6.27 s to 6.92 s, under the orchestrator's limit of about 2 s.
- Nine breaks, one at a time, each red in the tests that cover it. Eight in `internal/store/digest_query.go`: the period's start, the status filter, status case, NULL status, severity case, CVSS sort direction, sent versions, and the total count. One in the helper's `pending` predicate. Every changed test failed at least one of them. Each file was restored with `git checkout --`.
- `golangci-lint` on `./internal/store/` is clean.

**Also in this PR.**
- The plan of PR #573 (`dev/plans/2026-12-22-store-expand-row-counts-plan.md`) records its merge commit, `a770bcf3`.
