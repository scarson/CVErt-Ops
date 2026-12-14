# Test audit inventory for alert, notify, workers and small packages

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-alert-notify-17051d`
> **Campaign:** test-suite audit of 2026-12-14 (rules in `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` once the orchestrator's docs PR lands)

## What was built

| Item | Files | Description |
|---|---|---|
| Per-package inventories and findings | `dev/test-suite-audits/2026-12-14/inventory-internal-alert.md`, `inventory-internal-notify.md`, `inventory-internal-worker.md`, `inventory-internal-alert-dsl.md`, `inventory-internal-check.md`, `inventory-cmd-cvert-ops.md`, `inventory-alert-notify-small.md` | Shape, time (from the orchestrator's one-package-at-a-time baseline logs), fakes and helpers, tests that cannot fail, duplicates, placement, output hygiene, findings AN-1 to AN-54 ranked by cost, proposed fix units, helper requests H1-H3 for the `infra` session |

## Key implementation decisions

- **No test runs.** Counts come from a static `go/ast` inventory tool (`go-test-inventory`, built by the toolsmith for this audit) and timings from the baseline `go test -json` logs through `test-timing-report`. Each count in the files names its command.
- **Inclusive elapsed for serial sums.** Serial-test totals use each top-level test's inclusive elapsed (`tests.tsv` `elapsed_s`), so a parent's setup before its first subtest is counted; the first draft used the exclusive figure and under-counted by 10 s (Astra review).
- **Classification of the nine `SeedCorpus` callers in `internal/alert`** was done independently by this session and by Astra; five can use targeted merges, four need the corpus and would clone a seeded template.

## Gotchas discovered

- **The 5,002-merge candidate-cap test slows the tests after it.** The two `SeedCorpus` calls in the 70 s after `TestDryRunLookback_CandidateCap` took 36.3 s and 30.3 s against 13.7 s on a quiet database; only the merge-heavy feeds slowed. The cap fixtures cost about 39 s more than their own 114 s.
- **Three notify tests wait 15 s each on a blackholed SMTP address** (`192.0.2.1:25`, go-mail's default dial timeout); they set the package's whole window.
- **`TestEvaluateItemOverLimitGroupsNoRows` must stay serial:** `testing.AllocsPerRun` panics in a parallel test.
- **`testutil.SeedTestCVE` is the raw-SQL CVE insert that `dev/testing-pitfalls.md` section 7 forbids**, with 125 call sites in the repository.

## Quality checks

- **Review:** Astra (`codex-collab` session `cvert-testaudit-alert-notify`, turns 1 and 2, both finished normally); every valid finding of turn 2 applied.
- **Tests:** none run (inventory phase). Full suite: not run since `36c52358`.
