# CI: one standalone vet

**Date:** 2026-12-14
**Branch:** `claude/test-audit-ci-workflow`
**Context:** test-suite audit of 2026-12-14, infra area, the CI unit, finding INFRA-18 (`dev/test-suite-audits/2026-12-14/inventory-ci.md`).

## What changed

`.github/workflows/ci.yml` loses two vet steps, the per-shard `go vet ./internal/api/...` in "Test: API" and `go vet ./internal/store/...` in "Test: Store". They ran once per matrix shard, four times in all, at 33 to 66 s each.

"Test: Other" keeps its `go vet ./...`, which covers both subtrees. Neither of the removed steps passed build tags or flags, and neither does the kept one. "Test: Other" builds `web/dist` before vetting, which `internal/api` needs to compile. Comments in the three jobs now say where each package is vetted.

## Quality checks

The PR's own CI run is the check. `actionlint` is not installed on this host, so it did not run, and it was not installed.
