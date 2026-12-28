# Test audit: inventory and findings for internal/api

## What was built

| Item | Description |
|---|---|
| `dev/test-suite-audits/2026-12-14/inventory-internal-api.md` | Inventory and ranked findings for the `internal/api` tests (1,199 top-level tests, 2,047 cases): shape, time from the orchestrator's baseline log, fakes and helpers, tests that cannot fail, duplicates, placement, 22 findings, 4 helper requests for `internal/testutil`, and sequenced fix units |

No code or test changed. No test was run. Times come from the campaign's baseline log (`go test -json` of the package alone, no `-race`).

## Key implementation decisions

- **Serial time is measured from the log, not from source.** A top-level test is serial when it has no `pause` event. The serial phase ends at the first `cont` event of a top-level test. Earlier `cont` events belong to parallel subtests of a serial parent.
- **No package-level saving is claimed for replacing register and login.** An uncontended serial probe gives 0.09-0.15 s per case. Under parallel load the saving cannot be read from the log, so the proposed fix pilots the helper on one file and measures before converting the rest.
- **The Astra collaborator's findings are credited and marked by confirmation.** Three of its "cannot fail" claims were read and confirmed in code. The others are left for the fix units to confirm with break tests. Its review of the draft corrected the timing model, the cost estimates, the CI shard projection and two unsafe fix proposals (a shared org for the state-machine table, and the feeds registry, which is reset).

- **Fix units are marked against files that other open work claims.** The session fixing API contract defects (PRs #331-#333 and two more) and the fan-out work claim 19 test files in this package. Section 8 of the inventory lists which units wait for those merges.

## Gotchas discovered

- **`SeedCorpus` and `GoldenPatch(t, "nvd", ...)` call `t.Setenv`.** Every caller is therefore serial, and those four tests take 79.2 s of the package's 138.7 s.
- **The whole-run mean of tests in flight hides the serial phase.** The mean is 6.05, but it averages 101.3 s with at most two tests in flight and 36.2 s at about 24.
- **A static serial-test check must look for `t.Parallel()` at the top level of the function only.** A subtest's `t.Parallel()` hid `TestDryRun_StatementTimeoutAnswersTimeLimit` (10.2 s serial) from the first pass.
- **Count serial tests from events that have a `Test` field.** The package's own `pass` event has none, and counting it gave 92 instead of 91.
- **The phase-11 MFA report's claim that MFA security events are never asserted is out of date.** `newMFAServerWithEvents` asserts them. 23 emitted event types are still named in no API test.

## Quality checks

- **go build / golangci-lint / tests:** not applicable, documentation only.
- **Review:** Astra (Codex session `cvert-testaudit-api`) did one review round on the draft, turn 2. Its valid findings were applied.
