# Test-suite audit, 2026-12-14: consolidated findings

Findings from every area of the audit, ranked by what each costs, with the fix unit each is assigned to and its state. The per-package evidence stays in the `inventory-*.md` files in this directory; this file ranks across packages and does not repeat their detail. Timings are from `baseline-timings.md` (one run per package, 965 s of wall-clock for the Go suite, 17.95 s for Vitest).

Finding IDs are the inventories' own: `AN-` in the alert, notify, worker and small-package inventories, `WEB-` in `inventory-web-vitest.md`. Helper requests `H1` to `H3` are defined in `inventory-alert-notify-small.md`.

**State of this file (2026-12-14, 07:13 UTC):** the `web` and `alert-notify` inventories are merged. The `api`, `store-data` and `infra` inventories are still being written, so their rows are missing and the ranking will change.

## 1. Ranked by wall-clock

Seconds are baseline wall-clock for the package that holds the tests. A serial test's time is wall-clock one for one. A saving is an estimate until the fix PR measures it.

| Rank | Finding | Cost in the baseline | Fix | Unit, owner | State |
|---:|---|---:|---|---|---|
| 1 | Nine serial tests in `internal/alert` call `testutil.SeedCorpus` (AN-1). One seed is about 14 s on a quiet database: 5.5 to 6.5 s of real rate-limiter waits in the MSRC, Red Hat and OSV adapters and 7 to 8 s for 166 merges | 191.8 s | Five tests need two or three CVEs: build them with `merge.Ingest` and run in parallel. Four need the corpus: clone a seeded template database (helper H1) | `U-alert-corpus` then `U-alert-template`, `alert-notify`; H1 and H1a, `infra` | Four of the five targeted replacements assigned. The fifth is in a file claimed by other work. Template waits for H1 |
| 2 | Four candidate-cap tests in `internal/alert` seed 5,000 to 5,100 CVEs because the cap is a constant (AN-2) | 114.4 s, and about 39 s more in the two tests after them | A cap field on `Evaluator` with a test-only setter | `U-alert-cap`, `alert-notify` | Production change: waits for Sam (`DECISIONS.md`, "Production changes that exist only to make tests cheaper or quieter") and for the fan-out-per-event work to merge |
| 3 | 78 of 92 serial tests in `internal/alert` have no reason to be serial (AN-3) | up to about 20 s | `t.Parallel()` | `U-alert-seeding`, `alert-notify` | Waits for the fan-out-per-event work (claimed files) |
| 4 | Three `internal/notify` tests dial an unroutable SMTP address and wait for the mail library's 15 s dial timeout (AN-20) | about 14 s of a 23.7 s window | Dial a local port that refuses at once; assert a dial error | `U-notify-smtp`, `alert-notify` | Waits for the fan-out-per-event work (claimed files) |
| 5 | A pagination test in `internal/alert` makes 1,050 single-row inserts (AN-4) | about 6 s | Concurrent `merge.Ingest` loop (helper H2) or a page-size setter | `U-alert-cap`, `alert-notify` | As rank 2 |
| 6 | One property test in `internal/check` makes 2.1 million comparisons in one goroutine (AN-14, AN-15) | about 5 s of a 5.8 s window | Partition into parallel subtests; same pairs, same assertions | `U-check`, `alert-notify` | Assigned |
| 7 | `internal/worker` tests wait on real 2 s poll ticks and 3 s and 5 s sleeps (AN-30, AN-32) | 1.2 s wall-clock, 14 s of summed sleep | `testing/synctest` | `U-worker`, `alert-notify` | Assigned |
| 8 | Six Vitest spec files that never touch the DOM run in jsdom (WEB-2); a seventh also passes under node | 6.35 s against 1.01 s for the six alone; about 1 s of a full run | `// @vitest-environment node` | web PR 1, `web` | Assigned |
| 9 | `reka-ui`'s index is 2.97 s of 5.77 s of import time in one measured spec (WEB-1) | not measured for the suite | Measure dependency pre-bundling; adopt only if the gain exceeds noise | web PR 1, `web` | Assigned |
| 10 | Two Inbucket containers start in `internal/notify/email_test.go` (AN-25); a 501-row seed loop (AN-26); small sleeps and a slow dial in `cmd/cvert-ops` and `internal/secure` (AN-40, AN-52, AN-53, AN-7) | about 1 s each or less | Shared container (H3); merge-backed bulk builder (H2); refusing address; `synctest` | `U-notify-mail`, `U-notify-smtp`, `U-small`, `alert-notify` | `U-small` assigned; the others wait for helpers or claimed files |

If ranks 1 to 3 land as estimated, `internal/alert` goes from about 349 s to about 40 to 60 s (the `alert-notify` inventory's estimate, not a measurement), which is about 30% of the whole Go baseline.

## 2. Tests that cannot fail, or that pass with the behaviour broken

No test found so far asserts only what its own fake returned.

| Finding | Tests | Evidence | Fix | Unit | State |
|---|---:|---|---|---|---|
| Vitest tests that still pass when the behaviour in their title is broken (WEB-3) | 20 | `inventory-web-vitest.md` section 5: 19 shown by breaking the production code, 1 by reading it. The worst: no test fails when every org-scoped 403 is reported as a suspension | The stronger assertion tabled per test, each shown failing against the same break | web PR 2 | 18 assigned; the other 2 belong to a component Sam ruled deleted |
| `TestRuleCache_*` in `internal/alert` store nil rules and check only that a lookup finds something (AN-6) | 5 | `evaluator_test.go:33,1747,1775,1807,1827` | Store distinct rules and assert which one comes back | `U-alert-seeding` | Waits (claimed file) |
| Evaluator tests on raw-SQL CVE rows with made-up `material_hash` values and no child rows (AN-5) | 62 call sites | `evaluator_test.go:87,214,340`; forbidden by `dev/testing-pitfalls.md` section 7 | Merge-pipeline builders | `U-alert-seeding` | Waits (claimed files) |
| `internal/worker` stale-recovery tests never reach `RecoverStaleJobs` (AN-31) | 3 | `inventory-internal-worker.md` section 4 | `synctest`, advance virtual time, assert the calls | `U-worker` | Assigned |
| `internal/notify` webhook tests that pass when the send fails (AN-22) | 5 | `webhook_test.go:157,219,236` and two more | Require the send to succeed; assert the specific error | `U-notify-clients` | Waits (shares files with claimed work) |
| `internal/alert/dsl` error tests that cannot tell one error from another (AN-10) | 20 | `inventory-internal-alert-dsl.md` section 5 | Expected field and message per row | `U-dsl-tables` | Assigned, last in order |
| `TestWriter_NonBlocking` in `internal/audit` has no assertion (AN-51) | 1 | `inventory-alert-notify-small.md` | Add the assertion | `U-small` | Assigned |
| A notification assertion in `AdminOrgsView.test.ts` passes on an earlier test's call (part of WEB-7) | 1 | `inventory-web-vitest.md` section 6 | Reset the mock between tests | web PR 2 | Assigned |

## 3. Duplicated code and tests

| Finding | Size | Fix | Unit | State |
|---|---|---|---|---|
| `internal/alert/dsl`: 79 test functions that are rows of two tables (AN-10, AN-11) | about 780 lines | Tables with a named subtest per old function | `U-dsl-tables` | Assigned, last in order |
| `internal/alert/postfilter_test.go` repeats tests of a function that lives in `internal/alert/dsl` (AN-13) | 9 tests | Move the cases into the `dsl` table; none deleted | `U-dsl-tables` | Assigned |
| Vitest: 24 copies of a `RouterLink` stub, about 30 repeated DOM-helper definitions, repeated builders for CVE, user, org, group, member and watchlist data (WEB-5) | about 30 spec files | Helper modules in `web/src/__tests__/` | web PR 2 | Assigned |
| `internal/notify`: 28 inline HTTP receivers, 18 of them the same plain 200 receiver (AN-23) | 4 files | One `receiver` helper | `U-notify-clients` | Waits |
| `internal/alert`: `createTestOrg` raw insert at 62 call sites beside `testutil.MustCreateOrg` (AN-8) | 62 call sites | Use `MustCreateOrg` | `U-alert-seeding` | Waits |

No pair of tests has been found provably identical. No test deletion is proposed except the 19 Vitest tests of two components that nothing renders, which Sam ruled deleted with their components (`DECISIONS.md`).

## 4. Inconsistencies

| Finding | Size | Fix | Unit | State |
|---|---|---|---|---|
| `internal/notify` delivery tests use a plain HTTP client instead of the production `safeurl` client (AN-21); `dev/testing-pitfalls.md` section 8 asks for the production client | 58 call sites | A `receiverClient` helper built on `notify.BuildSafeClient` | `U-notify-clients` | Waits |
| Vitest fixtures that differ from the API and are not type-checked (WEB-6) | 10 fixture groups | Builders typed from `schema.d.ts` | web PR 2 | Assigned |
| Test output that is not pristine: `internal/secure` 1,045 lines (AN-50), `internal/worker` 70 (AN-33), `internal/retention` and `internal/audit` 65 (AN-51), `internal/notify` 26 (AN-24), `cmd/cvert-ops` 18 and one `ERROR` line from `automemlimit` (AN-43, AN-41) | about 1,225 lines | Capture and assert where the code takes a logger; three of the fixes need a logger added to production types | `U-small`, `U-secure-logs`, `U-notify-logs`, `U-cmd-memlimit` | `U-small` assigned; the production changes are with Sam |
| Loops over table rows without `t.Run`, so a lost row is invisible in the log (AN-9, AN-12, AN-16, AN-27, AN-54) | about 28 tests | `t.Run` per row | with each package's unit | Partly assigned |

## 5. Shared helpers requested from `internal/testutil`

`infra` is the only session that changes `internal/testutil`. Requests so far, all from the `alert-notify` inventory:

| Request | What | Demand measured so far |
|---|---|---|
| H1 | A corpus-seeded template database per test binary and `NewSeededTestDB(t)` that clones it | 4 tests in `internal/alert` (82.7 s today); `SeedCorpus` has 11 more call sites in `internal/api`, `internal/store`, `internal/merge` and `internal/testutil` |
| H1a | `SeedCorpus` and `GoldenPatch("nvd")` without `t.Setenv`, and without the adapters' real rate-limiter waits | 11 serial tests in `internal/alert`; 5.5 to 6.5 s per remaining seed |
| H2 | A merge-backed bulk CVE builder | 4 tests in `internal/alert`, 1 in `internal/notify` |
| H3 | One shared SMTP test container per test binary | 2 starts in `internal/notify`, 1 in `internal/api` |

## 6. Held back by other work

Fix units that touch files claimed by work outside the campaign (`CAMPAIGN.md` section 3) are not started: `U-alert-cap`, `U-alert-seeding`, `U-notify-smtp`, `U-notify-clients`, `U-notify-logs`, and one of the five targeted corpus replacements. Together they hold ranks 2 to 5 above.

## 7. Product behaviour found on the way

| What | Where | State |
|---|---|---|
| The add-item and create-watchlist dialogs show "validation failed" without the server's field message | `web/src/components/watchlist/AddItemDialog.vue:130`, `CreateWatchlistDialog.vue:80` | Fix assigned as its own PR under TDD (`DECISIONS.md`) |
| `EmailSend` sets no dial timeout, so an unreachable SMTP host holds a delivery for the mail library's 15 s default | `internal/notify/email.go:26` | Recorded. Not a defect by itself; no change proposed |
