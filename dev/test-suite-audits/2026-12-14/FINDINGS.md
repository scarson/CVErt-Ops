# Test-suite audit, 2026-12-14: consolidated findings

Findings from every area of the audit, ranked by what each costs, with the fix unit each is assigned to and its state. The per-package evidence stays in the `inventory-*.md` files in this directory; this file ranks across packages and does not repeat their detail. Timings are from `baseline-timings.md` (one run per package, 965 s of wall-clock for the Go suite, 17.95 s for Vitest).

Finding IDs are the inventories' own: `AN-` in the alert, notify, worker and small-package inventories, `API-` in `inventory-internal-api.md`, `WEB-` in `inventory-web-vitest.md`. The inventories number their helper requests differently, so section 5 names each helper by what it does.

**State of this file (2026-12-14, 07:20 UTC):** the `web`, `alert-notify` and `api` inventories are merged. The `store-data` and `infra` inventories are still being written, so their rows are missing and the ranking will change.

## 1. Ranked by wall-clock

Seconds are baseline wall-clock for the package that holds the tests. A serial test's time is wall-clock one for one. A saving is an estimate until the fix PR measures it.

| Rank | Finding | Cost in the baseline | Fix | Unit, owner | State |
|---:|---|---:|---|---|---|
| 1 | Nine serial tests in `internal/alert` call `testutil.SeedCorpus` (AN-1). One seed is about 14 s on a quiet database: 5.5 to 6.5 s of real rate-limiter waits in the MSRC, Red Hat and OSV adapters and 7 to 8 s for 166 merges | 191.8 s | Five tests need two or three CVEs: build them with `merge.Ingest` and run in parallel. Four need the corpus: clone a seeded template database (helper H1) | `U-alert-corpus` then `U-alert-template`, `alert-notify`; H1 and H1a, `infra` | Four of the five targeted replacements assigned. The fifth is in a file claimed by other work. Template waits for H1 |
| 1b | Four serial tests in `internal/api` call `SeedCorpus` (API-1); three more are serial because `GoldenPatch(t, "nvd", ...)` sets an environment variable (API-3). The serial phase is 101 s of the package's 139 s, and almost all of it falls in CI shard `^Test[A-I]` | 79.2 s, plus 2.9 s | The same seeded template, then `t.Parallel()`; the saving is moving the seed out of the serial phase and paying it once | `API-U1`, `api`; the template and the no-`Setenv` golden helpers, `infra` | Waits for the helpers; `cves_test.go` is also held by an open API contract PR |
| 2 | Four candidate-cap tests in `internal/alert` seed 5,000 to 5,100 CVEs because the cap is a constant (AN-2) | 114.4 s. The two corpus seeds that ran right after one of these tests took 30 to 36 s instead of about 14 s; that excess is already counted in rank 1 and its cause is not proven | A cap field on `Evaluator` with a test-only setter | `U-alert-cap`, `alert-notify` | Production change, approved by Sam on Astra's agreement, with Astra's conditions as acceptance criteria (`DECISIONS.md`, "Production changes: Astra's answer and what was decided"). Waits for the fan-out-per-event work to merge |
| 3 | Three `internal/notify` tests dial an unroutable SMTP address and wait for the mail library's 15 s dial timeout (AN-20) | about 14 s of a 23.7 s window | Dial a local port that refuses at once; assert a dial error | `U-notify-smtp`, `alert-notify` | Waits for the fan-out-per-event work (claimed files) |
| 4 | 78 of 92 serial tests in `internal/alert` have no reason to be serial (AN-3) | up to about 20 s; an upper bound, because parallel tests then compete for the database | `t.Parallel()` | `U-alert-seeding`, `alert-notify` | Waits for the fan-out-per-event work (claimed files) |
| 4b | `TestSmokeHealthz` in `internal/api` starts its own Postgres container, with no owner labels, so a killed run leaves it behind (API-6) | 12.2 s parallel test, one extra container | `testutil.NewTestDB` | `API-U2`, `api` | Assigned |
| 4c | Three `internal/api` tests each start an Inbucket SMTP container (API-7), and none checks that a message arrived | 11.3, 9.4 and 6.8 s parallel tests, three containers | One SMTP sink per test binary with a per-test mailbox; then assert receipt | `API-U3`, `api`; the sink, `infra` | Waits for the helper |
| 4d | `TestOpenAPISecurity_MatchesEnforcement` sends every operation with every credential, one request after another (API-8) | 11.9 s parallel test | Measure first; parallel subtests if the requests dominate | `API-U10`, `api` | After `API-U1` (same file) |
| 4e | `TestDryRun_StatementTimeoutAnswersTimeLimit` in `internal/api` waits for the production 10 s dry-run timeout, serially (API-2) | 10.2 s | None. The test proves both routes enforce the production 10-second limit, and an exported setter in `internal/alert` would lose that | | Decided: no change (`DECISIONS.md`, "Production changes: Astra's answer and what was decided") |
| 4f | Registration and login over HTTP in about 660 `internal/api` tests run Argon2id twice (API-5) | not measurable from the log; 0.09 to 0.15 s per case in a serial probe; weighs more on 4-vCPU CI runners | A caller helper that creates the user through the store and signs a token; only for tests whose precondition is "an authenticated user with this role" | `API-U4a` pilot on `orgs_test.go`, `api` | Assigned; its before-and-after numbers decide the other five conversion units |
| 5 | A pagination test in `internal/alert` makes 1,050 single-row inserts (AN-4) | about 6 s | Concurrent `merge.Ingest` loop (helper H2) or a page-size setter | `U-alert-cap`, `alert-notify` | As rank 2 |
| 6 | One property test in `internal/check` makes 2.1 million comparisons in one goroutine (AN-14, AN-15) | about 5 s of a 5.8 s window | Partition into parallel subtests; same pairs, same assertions | `U-check`, `alert-notify` | Assigned |
| 7 | `internal/worker` tests wait on real 2 s poll ticks and 3 s and 5 s sleeps (AN-30, AN-32) | 1.2 s wall-clock, 14 s of summed sleep | `testing/synctest` | `U-worker`, `alert-notify` | Assigned |
| 8 | Six Vitest spec files that never touch the DOM run in jsdom (WEB-2); a seventh also passes under node | 6.35 s against 1.01 s for the six alone; about 1 s of a full run | `// @vitest-environment node` | web PR 1, `web` | Assigned |
| 9 | `reka-ui`'s index is 2.97 s of 5.77 s of import time in one measured spec (WEB-1) | not measured for the suite | Measure dependency pre-bundling; adopt only if the gain exceeds noise | web PR 1, `web` | Assigned |
| 10 | Two Inbucket containers start in `internal/notify/email_test.go` (AN-25); a 501-row seed loop (AN-26); small sleeps and a slow dial in `cmd/cvert-ops` and `internal/secure` (AN-40, AN-52, AN-53, AN-7) | about 1 s each or less | Shared container (H3); merge-backed bulk builder (H2); refusing address; `synctest` | `U-notify-mail`, `U-notify-smtp`, `U-small`, `alert-notify` | `U-small` assigned; the others wait for helpers or claimed files |

If ranks 1, 2 and 4 land as estimated, `internal/alert` goes from about 349 s to about 40 to 60 s (the `alert-notify` inventory's estimate, not a measurement), which is about 30% of the whole Go baseline.

## 2. Tests that cannot fail, or that pass with the behaviour broken

Three tests assert only their own fake: `TestDBLockout_CaseInsensitive`, `TestDBLockout_DifferentEmails` and `TestDBLockout_AdminUnlockWorks` in `internal/api/lockout_test.go` (API-12). They are with Sam and unchanged (`DECISIONS.md`, "Three tests that assert only their own fake").

| Finding | Tests | Evidence | Fix | Unit | State |
|---|---:|---|---|---|---|
| `internal/api` tests whose assertion a broken implementation still passes (API-11): three tier-limit tests that check the problem type only if the answer happens to be 403, a recoverer test in which nothing panics, a 404 test served by the SPA fallback, OAuth state tests that fail on a missing cookie before the comparison they name | 17 (3 confirmed by the `api` session, 14 from Astra's static analysis, to be confirmed in the fix unit) | `inventory-internal-api.md` section 4 | Make each reach the code its name claims, each with a break test | `API-U6a` to `API-U6f`, `api` | `API-U6f` and `API-U6b` assigned; the others follow the files they share |
| `internal/api` tests with status-only or "anything but X" assertions, mail never checked, and seven disabled-account tests that cannot tell a disabled user from a stale token (API-13) | 13, and a group of 7 | `inventory-internal-api.md` section 4, "Narrower gaps" | Tighten the assertion; separate the stale-token case | `API-U6a` to `API-U6f` | As above |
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
| `internal/api`: about 40 server builders and 112 inline `NewServer` calls that differ in a few config fields (API-14); 74 per-endpoint request helpers, 161 literal CSRF headers and 367 dropped `http.NewRequest` errors (API-15) | most of the 106 test files | One server builder with options and one authenticated request helper, adopted file by file with the caller helper | `API-U4a` to `API-U4f`, `API-U8a` to `API-U8d` | Pilot assigned |
| `internal/api`: nine `TestPatchStateMachine_*` tests of about 40 lines each are one table (API-16) | about 360 lines | One table with nine named subtests, each with its own database | `API-U5` | After the conversion of `alert_rules_test.go`, which an open API contract PR holds |
| `internal/api`: two OIDC provider fakes (one in `internal/testutil`) and two GitHub fakes (API-17) | 36 RSA key generations | `MockOIDC` options; one configurable GitHub fake | `API-U7`; the options, `infra` | Waits for the helper |
| `internal/api`: 14 per-endpoint "requires authentication" tests overlap one route-wide test (API-21) | 14 tests | None: they are not identical, and no deletion is proposed | | Recorded |
| `internal/alert`: `createTestOrg` raw insert at 62 call sites beside `testutil.MustCreateOrg` (AN-8) | 62 call sites | Use `MustCreateOrg` | `U-alert-seeding` | Waits |

No pair of tests has been found provably identical. No test deletion is proposed except the 19 Vitest tests of two components that nothing renders, which Sam ruled deleted with their components (`DECISIONS.md`).

## 4. Inconsistencies

| Finding | Size | Fix | Unit | State |
|---|---|---|---|---|
| `internal/notify` delivery tests use a plain HTTP client instead of the production `safeurl` client (AN-21); `dev/testing-pitfalls.md` section 8 asks for the production client | 58 call sites | A `receiverClient` helper built on `notify.BuildSafeClient` | `U-notify-clients` | Waits |
| Vitest fixtures that differ from the API and are not type-checked (WEB-6) | 10 fixture groups | Builders typed from `schema.d.ts` | web PR 2 | Assigned |
| Test output that is not pristine: `internal/secure` 1,045 lines (AN-50), `internal/worker` 70 (AN-33), `internal/retention` and `internal/audit` 65 (AN-51), `internal/notify` 26 (AN-24), `cmd/cvert-ops` 18 and one `ERROR` line from `automemlimit` (AN-43, AN-41) | about 1,225 lines | Capture and assert where the code takes a logger; three of the fixes need a logger added to production types | `U-small`, `U-secure-logs`, `U-notify-logs`, `U-cmd-memlimit` | `U-small`, `U-secure-logs` (default-log capture, no production change) and `U-cmd-memlimit` (Linux-only import, approved) assigned; the `notify.Dispatcher` lines are captured in tests, after the fan-out-per-event work; a logger on `worker.Pool` is left for Sam |
| Loops over table rows without `t.Run`, so a lost row is invisible in the log (AN-9, AN-12, AN-16, AN-27, AN-54) | about 28 tests | `t.Run` per row | with each package's unit | Partly assigned |
| 14 `internal/api` password-reset tests use fixtures that point at the host's port 1025 (API-18). The baseline shows 15 failed delivery attempts; on a machine with the dev Mailpit running they send real mail into it | 14 tests | Route them to the per-binary SMTP sink | `API-U3` | Waits for the helper |
| `newAuthTestServer` in `internal/api` discards `NewServer`'s error at 58 call sites; one test reads the whole log buffer with `strings.Contains` (API-22) | 2 files | Check the error; select records with `JSONRecords` | `API-U6f` | Assigned |

Placement: 34 public `*Store` methods that API handlers call have no direct test in `internal/store` (API-19), and 23 security event types emitted by `internal/api` are named in no API test (API-20). Both are new coverage and are with Sam (`DECISIONS.md`, "New coverage the audit found missing").

## 5. Shared helpers requested from `internal/testutil`

`infra` is the only session that changes `internal/testutil`. Requests so far, from the `alert-notify` and `api` inventories:

| Helper | Demand measured so far |
|---|---|
| A corpus-seeded template database per test binary, and a constructor that gives a test a private clone of it. No `t.Setenv` in the calling test. A fixture that makes its own database today must be able to start from the clone | 4 tests in `internal/alert` (82.7 s), 4 in `internal/api` (79.2 s); `SeedCorpus` has 7 more call sites in `internal/store`, `internal/merge` and `internal/testutil` |
| `SeedCorpus`, `GoldenPatch` and `GoldenAdvisory` without `t.Setenv("NVD_API_KEY")`, and without the adapters' real rate-limiter waits | 11 serial tests in `internal/alert`, 3 in `internal/api`; 5.5 to 6.5 s of waits per remaining seed |
| A merge-backed bulk CVE builder (N CVEs through `merge.Ingest` concurrently, with options for scores, status and dates) | 4 tests in `internal/alert`, 1 in `internal/notify` |
| One SMTP sink per test binary with a mailbox reader that separates each test's messages | 2 container starts in `internal/notify`, 3 in `internal/api`, and the 14 password-reset tests above |
| `MockOIDC` options for Google's claims and endpoint paths, with one RSA key per binary | replaces a package-local Google fake in `internal/api` (13 calls) |

## 6. Held back by other work

Fix units that touch files claimed by work outside the campaign (`CAMPAIGN.md` section 3) are not started: `U-alert-cap`, `U-alert-seeding`, `U-notify-smtp`, `U-notify-clients`, `U-notify-logs`, one of the five targeted corpus replacements, and the `internal/api` units that touch the 19 test files held by the API contract work (`API-U1` in part, `API-U4c` to `API-U4f` in part, `API-U5`, `API-U6a`). Together they hold ranks 2 to 5 above.

## 7. Product behaviour found on the way

| What | Where | State |
|---|---|---|
| The add-item and create-watchlist dialogs show "validation failed" without the server's field message | `web/src/components/watchlist/AddItemDialog.vue:130`, `CreateWatchlistDialog.vue:80` | Fix assigned as its own PR under TDD (`DECISIONS.md`) |
| `EmailSend` sets no dial timeout, so an unreachable SMTP host holds a delivery for the mail library's 15 s default | `internal/notify/email.go:26` | Recorded. Not a defect by itself; no change proposed |
