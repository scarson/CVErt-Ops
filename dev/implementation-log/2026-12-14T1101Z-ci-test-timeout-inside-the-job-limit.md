# CI: test timeout inside the job limit

**Date:** 2026-12-14
**Branch:** `claude/test-audit-ci-workflow`
**Context:** test-suite audit of 2026-12-14, infra area, the CI unit, finding INFRA-20 (`dev/test-suite-audits/2026-12-14/inventory-ci.md` section 6).

## What changed

The three Go test commands in `.github/workflows/ci.yml` now take `-timeout=10m`. Before, "Test: API" and "Test: Store" used `-timeout=1800s` and "Test: Other" used `900s`. Every job has `timeout-minutes: 15`, so a stuck binary ran into the job limit first and was killed without a Go stack dump. With `-timeout=10m`, a stuck binary is much more likely to fail inside Go first and print every goroutine's stack. That is not guaranteed. The limit runs per test binary from when the binary starts, and "Test: Other" runs many binaries in one `go test`, so a binary that starts late in the job and hangs can still reach the 15-minute job limit first.

`-timeout` applies to each test binary, not to the job. The margin, from the last 8 successful CI runs on pull requests (single runs, 2026-12-14 10:32 to 10:46Z):
- **Longest jobs:** "Test: Other" 378 s, "Test: API (A-I)" 286 s, "Test: API (J-Z)" 278 s, "Test: Store (J-Z)" 183 s, "Test: Store (A-I)" 145 s. These include setup and builds.
- **Slowest test binaries** in the latest of those runs: `internal/alert` 129 s, `internal/api` 94 s, `internal/check` 89 s. The orchestrator's earlier figures were about 190 s for `internal/alert` and 150 s for `internal/check`.

So the 600 s limit per binary is more than three times the slowest binary seen.

## Quality checks

The PR's own CI run is the check.
