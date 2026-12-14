# Targeted CVEs instead of the seeded corpus in three alert tests

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-alert-corpus`
> **Plan:** `dev/plans/2026-12-14-test-audit-alert-corpus.md` (test-suite audit fix unit; findings AN-1 and AN-9 in `dev/test-suite-audits/2026-12-14/inventory-internal-alert.md`)

## What was built

| Test | Fixture now | Parallel |
|---|---|---|
| `TestDryRunRule_OtherOrgWatchlistMatchesNothing` | the two listed CVEs and an unlisted critical CVE in the look-back window | yes |
| `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` | a critical CVE in the look-back window, a high one before it, a low one in it; asserts the exact activation set and a look-back total of 1 | yes |
| `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` | two critical CVEs and a low one; asserts the control count is exactly 2 | yes |
| `TestKEVFields_DateComparisons`, `TestKEVFields_SeededCorpus` | unchanged fixtures; one `t.Run` per row (14 and 3) | unchanged |

`internal/alert/targeted_cves_test.go` holds `ingestTargetedCVE`, which writes one CVE through `merge.Ingest` as an NVD record.

## Key implementation decisions

- **Every fixture has a negative control** that a plausible bug would let through: an unlisted CVE, a CVE outside the look-back window, a low CVE. Breaks showed the unlisted CVE, the low CVE and the exact control count turning their tests red; no break admitted the out-of-window CVE on its own (the break that dropped the rule's predicates kept the date restriction).
- **`TestProductMatch_SeededCorpus` stays on the corpus.** It checks exact product sets, and five targeted golden records (the three matches, jsPDF with `node.js` as `target_sw`, and Chrome under Brotli's vendor) caught the regressions tried against them, but the corpus holds further near misses (another Chrome CVE, `indy-node`). The orchestrator's rule is to keep an exact-set test on the corpus unless a smaller set demonstrably rejects the same records; it moves to the seeded template later. Product rows come only from the NVD and MITRE adapters, so a helper that returns all golden patches of one feed would make a cheaper exact equivalent possible.

## Gotchas discovered

- **The break that bypasses row-level security in the dry-run fails only the subtest compiled for the owning org.** The caller-compiled rule's SQL names the caller's org, so it still matches nothing. Expected; predicted by Astra.

## Quality checks

- **Tests:** through `test-targeted`, see the PR body for the final before-and-after run of the five tests in scope. `--count 3 --race` on the three tests made parallel: PASS, 7 cases. Case diff: 17 added (the new subtests), none removed, no status change.
- **Break tests:** seven breaks on the tests kept in this change, each red, each restored with `git checkout -- <file>`.
- **golangci-lint** `--allow-parallel-runners ./internal/alert/...`: 0 issues.
- **Full suite:** not run since `b901ddaf`.
