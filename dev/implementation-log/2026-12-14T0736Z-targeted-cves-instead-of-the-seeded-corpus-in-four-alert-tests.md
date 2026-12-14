# Targeted CVEs instead of the seeded corpus in four alert tests

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-alert-corpus`
> **Plan:** `dev/plans/2026-12-14-test-audit-alert-corpus.md` (test-suite audit fix unit; findings AN-1 and AN-9 in `dev/test-suite-audits/2026-12-14/inventory-internal-alert.md`)

## What was built

| Test | Fixture now | Parallel |
|---|---|---|
| `TestDryRunRule_OtherOrgWatchlistMatchesNothing` | the two listed CVEs and an unlisted critical CVE in the look-back window | yes |
| `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` | a critical CVE in the look-back window, a high one before it, a low one in it; asserts the exact activation set and a look-back total of 1 | yes |
| `TestProductMatch_SeededCorpus` | golden NVD and MITRE records of the three matched CVEs plus jsPDF (`node.js` as `target_sw`) and Chrome (Brotli's vendor) | no: `testutil.GoldenPatch(t, "nvd", ...)` calls `t.Setenv` |
| `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` | two critical CVEs and a low one; asserts the control count is exactly 2 | yes |
| `TestKEVFields_DateComparisons`, `TestKEVFields_SeededCorpus` | unchanged fixtures; one `t.Run` per row (14 and 3) | unchanged |

`internal/alert/targeted_cves_test.go` holds `ingestTargetedCVE`, which writes one CVE through `merge.Ingest` as an NVD record.

## Key implementation decisions

- **Every fixture has a negative control** that a plausible bug would let through: an unlisted CVE, a CVE outside the look-back window, a low CVE, a near-miss CPE and a same-vendor product. Each was shown to turn its test red under a break of the code under test.
- **Product rows come only from the NVD and MITRE adapters** (`CPEMatches` and `CNAAffected` are set nowhere else), so the five golden records are every record that could put a product row for these rules in the database, and the exact-set assertions keep their meaning.

## Gotchas discovered

- **The break that bypasses row-level security in the dry-run fails only the subtest compiled for the owning org.** The caller-compiled rule's SQL names the caller's org, so it still matches nothing. Expected; predicted by Astra.

## Quality checks

- **Tests:** the six tests through `test-targeted`: before PASS, 10 cases, package elapsed 80.06 s; after PASS, 27 cases, 30.71 s. The four changed tests took 65.21 s before and 1.30 s after. `--count 3 --race` on the three tests made parallel: PASS, 7 cases. Case diff: 17 added (the new subtests), none removed, no status change.
- **Break tests:** ten breaks, each red, each restored with `git checkout -- <file>`.
- **golangci-lint** `--allow-parallel-runners ./internal/alert/...`: 0 issues.
- **Full suite:** not run since `b901ddaf`.
