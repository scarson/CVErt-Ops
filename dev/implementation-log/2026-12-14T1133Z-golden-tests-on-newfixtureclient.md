# Golden tests on testutil.NewFixtureClient

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data: the client part of U-feed-4 (SD-57), the NVD part of SD-60, and the EPSS NVD-key transport, after PR #420. Plan: `dev/plans/2026-12-14-golden-tests-on-newfixtureclient-plan.md`. Commit `4a0e142f` on branch `claude/feed-golden-fixture-client`.

## What was built

- The `nvd`, `mitre`, `redhat`, `msrc` and `epss` golden tests build their fixture clients with `testutil.NewFixtureClient`, which refuses every destination but the test's fixture server and removes the `apiKey` and `Authorization` headers. Each test keeps its own fixture server, adapter, `Fetch` call and assertions; no fixture file changed.
- The NVD golden tests no longer set `NVD_API_KEY` and run in parallel (8 tests).
- The EPSS golden test's local `withoutNVDAPIKey` transport and its test are removed; testutil's own tests cover the header removal. Its fixture server still fails the test when a request carries `apiKey`.

No production code changed. Sharing the fixture servers themselves needs exported per-feed server constructors in testutil (H-7); `NewFixtureClient` does not cover U-feed-3 either (import cycle for in-package adapter tests, and they need a redirect-everything transport).

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\` (`*fc-*`).

- Case sets: `nvd` (8), `mitre` (6), `redhat` (2), `msrc` (1) SAME; `epss`: `TestWithoutNVDAPIKey_DropsTheHeader` removed, `TestApply_GoldenFiles` unchanged.
- `TestApply_GoldenFiles` and the 8 NVD golden tests pass with `--env NVD_API_KEY=would-leak-if-sent`.
- Break tests, restored with `git checkout --`: the EPSS client without header removal, with the key set (`golden_test.go:180: fixture request carried an NVD apiKey header`); the MITRE client with a wrong base (`golden_test.go:108: ... fixture client refused request to https://github.com`).
- `--race --count 3`: PASS for the five sets.
- `golangci-lint run --allow-parallel-runners` on the five packages: 0 issues.
- NVD timing: 0.16 s before, 0.20 s after (package elapsed); no saving to report.

## Gotchas

- `git checkout -- <file>` after a break test restores the committed file, not the working change: commit a change before mutating the same file for a break test.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
