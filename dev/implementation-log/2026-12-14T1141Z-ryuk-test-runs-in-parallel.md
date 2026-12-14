# The Ryuk test runs in parallel

**Date:** 2026-12-14
**Branch:** `claude/test-audit-container-tests-parallel`
**Context:** test-suite audit of 2026-12-14, infra area, finding INFRA-12 (`dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` section 6). This is the second half of the "testutil's own container tests" unit. INFRA-26 merged first (PR #427).

## What changed

INFRA-12 found two container tests that ran serially without a recorded reason:
- **`TestRyuk_ReapsOrphanedContainers` now calls `t.Parallel`.** Its helper's container carries no owner labels, and every orphan sweep lists only containers with `ownerPIDLabel` (`owner.go`, `removeOrphanedContainers`), so no sweep can remove it. It touches no package state.
- **`TestRemoveOrphanedContainers` stays serial, and a comment now says why.** Run in parallel, a parallel test's first container would run this binary's own sweep (`OwnerOption`'s `ownerOnce`). That sweep could remove the test's dead-owner container first, and the test would pass without its own `removeOrphanedContainers` call removing anything. The unit's condition was to go parallel only where the dead-owner container cannot be swept early, so this test is excluded. It took 1.6 s of the 19.5 s the finding counted.
- **Not fixed here:** another test binary's sweep can still remove the dead-owner container early, serial or not.

## Measurement

The campaign rule forbids running the whole package, so this measures a named set (`runs/infra/u12-tests.txt`): the Ryuk test plus the eight slowest parallel tests in wave 4's package run (the `NewCorpusDB` tests, `TestSeedCorpus`, `TestValidateGoldenCorpus_RejectsPartialFeed`). These are single runs:
- **Before:** 39.27 s, 10 cases (`20261214T113922Z-infra-u12-before.jsonl`).
- **After:** 20.92 s, 10 cases (`20261214T114016Z-infra-u12-after.jsonl`).
- **Case set:** the same; `diff-cases` reports no removals or status changes.
- **Ryuk:** it reaped the helper's container in both runs, after 12 s and 13 s.

Wave 4's whole-package run took 38.4 s with the Ryuk test serial (16.4 s), so a whole-package run should drop by about that much. The next package check would confirm it.

## Quality checks

- `golangci-lint run ./internal/testutil/...`: 0 issues.
- CI runs with Ryuk disabled, so the Ryuk test skips there, as before.
