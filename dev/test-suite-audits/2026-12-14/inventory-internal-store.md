# Inventory: `internal/store`

Area `store-data`. Audited commit `origin/dev` at `36c52358`. Static analysis plus the orchestrator's baseline log (`baseline/internal-store.jsonl` under `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\`). Commands run from the repository root unless they start with `cd`.

Finding IDs use the prefix `SD` (store-data). The findings for all packages of the area are numbered in one series, so IDs in this file are not contiguous.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 53 (52 with tests, plus `export_test.go`) | `ls internal/store/*_test.go \| wc -l` |
| Top-level tests | 657 (658 `func Test` including `TestMain`) | `awk` over `baseline/go-test-list.txt` (lines before the `ok .../internal/store` line); `grep -hcE '^func Test' internal/store/*_test.go \| awk '{s+=$1}END{print s}'` |
| Test cases including subtests | see section 2 | from the baseline log |
| `NewTestDB(` call sites | 649 | `grep -c 'NewTestDB(' internal/store/*_test.go \| awk -F: '{s+=$2}END{print s}'` |
| `SeedCorpus(` call sites | 3: `check_test.go:441`, `check_test.go:476`, `dsl_executor_test.go:325` | `grep -n 'SeedCorpus(' internal/store/*_test.go` |
| `GoldenPatch(` / `GoldenAdvisory(` | 0 | same with `GoldenPatch\(\|GoldenAdvisory\(` |
| `t.Parallel()` calls | 657 | `grep -c 't.Parallel()' internal/store/*_test.go \| awk -F: '{s+=$2}END{print s}'` |
| Top-level tests without `t.Parallel` | 5 (list below) | `awk` per function: a `func Test` with no `t.Parallel()` before the next `func` (command in section 1.1) |
| `t.Setenv` / `CaptureDefaultLog` | 2 `t.Setenv` in one test (`rls_session_test.go:148-149`), 0 `CaptureDefaultLog` | `grep -n 't.Setenv\|CaptureDefaultLog' internal/store/*_test.go` |
| `time.Sleep` | 4: `alert_event_feed_test.go:127` (20 ms poll), `cve_fix_first_seen_test.go:92` (10 ms), `scim_config_test.go:134,157` (10 ms each) | `grep -n 'time.Sleep' internal/store/*_test.go` |
| `WaitForLockWait` users | 26 calls in 10 files | `grep -c 'WaitForLockWait' internal/store/*_test.go \| grep -v ':0'` |
| `httptest` servers, extra containers | 0, 0 | `grep -c httptest internal/store/*_test.go` |
| Package-local helper functions (non-`Test`) | 109 | `grep -hcE '^func [a-z]' internal/store/*_test.go \| awk '{s+=$1}END{print s}'` |
| Assertion style | 5 files testify only (`org_deactivation`, `org_read_only_tx`, `scim_config`, `scim_groups`, `timeout`), 48 files `t.Fatalf`/`t.Errorf` only; no file mixes both | `grep -l stretchr/testify internal/store/*_test.go`, then per file `grep -cE '\b(require\|assert)\.'` and `grep -cE 't\.(Fatalf\|Errorf\|Fatal\|Error)\('` |

### 1.1 Serial top-level tests

Command: `cd internal/store; awk 'function out(){ if(name!="" && !par) print FILENAME":"start": "name } /^func /{out(); name=""; par=0; if($0 ~ /^func Test/){name=$2; start=FNR}} /t\.Parallel\(\)/{par=1} ENDFILE{out(); name=""}' *_test.go`

| Test | Why serial | DB | Notes |
|---|---|---|---|
| `TestReadCheckCandidates_EnrichmentFromCorpus` (`check_test.go:438`) | `SeedCorpus` calls `t.Setenv("NVD_API_KEY", ...)` (`internal/testutil/seedcorpus.go:184`) | yes | reads one seeded CVE with an EPSS score and a package row |
| `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` (`check_test.go:473`) | same | yes | reads one seeded CVE with KEV ransomware use and a package row |
| `TestExecuteDSLQuery_EmptySeverityLists` (`dsl_executor_test.go:323`) | same | yes | reads every visible corpus CVE (needs at least one with NULL severity) |
| `TestQueryExecMode_DefaultMatchesConfig` (`rls_session_test.go:147`) | `config.Load` reads the environment; `t.Setenv` is required | no | necessary |
| `TestSetStatementTimeout_CancelsSlowQuery` (`timeout_test.go:14`) | no reason found | yes | one clone in the serial phase |

Go runs every serial top-level test before it resumes any paused `t.Parallel` test, so the serial tests are on the package's critical path: the 649 parallel tests wait for all five. The three `SeedCorpus` callers each run the eight golden adapters, including the MSRC limiter (1 s between the three CSAF documents, `internal/feed/msrc/adapter.go:67,378`) and the Red Hat limiter (500 ms between the five detail pages, `internal/feed/redhat/adapter.go:69,453`), so each spends about 5.5 s waiting on limiters (3 s MSRC, 2.5 s Red Hat) besides its 166 merges. Estimated from the fixture counts (`find internal/feed/msrc/testdata/golden/csaf internal/feed/redhat/testdata/golden/detail -type f \| wc -l`: 3 and 5); the measured figure is in section 2.

The NVD key that forces the serial run changes no timing here: the NVD golden fixture is one page (`internal/feed/nvd/testdata/golden/page-001.json`: `totalResults` 29, `resultsPerPage` 29; the response `Date` matches the cursor's window end, so the first page is the last), and a new burst-1 limiter lets the first request through at once, so the 6 s keyless interval and the 0.6 s keyed one cost the same. `internal/feed/nvd/adapter.go:78-95` reads the key from the environment, which is why `seedcorpus.go` sets it. The key also adds the `apiKey` request header (`adapter.go:192-195`), which the fixture server ignores.

### 1.2 What each `SeedCorpus` caller needs

Same classification as `inventory-internal-alert.md` (AN-1 detail). "Writes corpus" means the test changes CVE data after the seed; the org each test creates with `checkOrg` (`check_test.go:40-43`) is org data and does not count.

| Test | s (baseline) | Asserts | Writes corpus | Needs | Proposal |
|---|---|---|---|---|---|
| `TestReadCheckCandidates_EnrichmentFromCorpus` (`check_test.go:438-468`) | 18.9 (includes container start) | The enrichment `ReadCheckCandidates` returns for the first corpus CVE with an EPSS score and a package row equals that CVE's stored severity, CVSS, KEV flags and EPSS score | No | Real corpus: a real record whose EPSS score came through the EPSS apply, which merge does not write. A targeted version would need one golden patch with a package row plus an EPSS apply for it, which `GoldenPatch` cannot give (it has no EPSS and no GHSA). | Seeded template (H-1), parallel |
| `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` (`check_test.go:473-497`) | 13.8 | The enrichment of the first corpus CVE that KEV marks as used in ransomware and that has a package row carries `InCISAKEV` and `KEVRansomwareUse` | No | Real corpus, cross-feed: the KEV flag comes from KEV, the package row from GHSA or OSV. Targeted is possible (`GoldenPatch(t, "kev", "CVE-2017-5638")` plus `GoldenAdvisory` of an OSV record for it) but rebuilds by hand what the corpus already has. | Seeded template (H-1), parallel |
| `TestExecuteDSLQuery_EmptySeverityLists` (`dsl_executor_test.go:323-400`) | 15.9 | A `null` or `[]` severity list in `not_in` matches every visible corpus CVE, including at least one with NULL severity, and in `in` matches none | No | Real corpus: the assertion is over the whole visible set, and it checks that the corpus holds a NULL-severity CVE | Seeded template (H-1), parallel |

All three only read CVE data, so a clone of a seeded template gives them what they read today. None should move to targeted CVEs: two depend on data that only the full pipeline (EPSS apply, cross-feed merge) produces, and the third asserts over the whole corpus.

## 2. Time

Wall-clock in the orchestrator's table (`per-package.tsv`, build included; serial baseline of the whole suite 965 s): internal/store 80 s.

From `baseline/internal-store.jsonl` (orchestrator's serial per-package run, no `-race`), read with `test-timing-report --out <dir> --top 30 baseline/internal-store.jsonl` (toolsmith tool; the report is kept under `runs/store-data/baseline-report/store/`).

| What | Value |
|---|---|
| Package elapsed (`pass` event) | 76.3 s |
| Test cases including subtests | 712 (699 leaf, 13 parents), all passed |
| Run window, first test start to last end | 73.5 s |
| Summed test time | 403 s (5.5 tests in flight on average) |
| Time with exactly one test in flight | 48.6 s, from 0 to 48.5 s: the serial phase |
| Serial phase | `TestReadCheckCandidates_EnrichmentFromCorpus` 18.87 s (includes container start and template migration, about 4 s judging from the first DB test of other packages: `internal/ingest` 4.28 s, `internal/feed/epss` 4.23 s), `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` 13.78 s, `TestExecuteDSLQuery_EmptySeverityLists` 15.87 s. The other two serial tests take under 0.1 s. |
| Parallel phase | 48.5 s to 73.5 s: 25 s for 652 tests |

The three `SeedCorpus` callers make up 48.5 of the package's 76.3 s. One `SeedCorpus` call takes about 13 s on this host, not the 5.5 s the static estimate gave: per-feed timestamps in `baseline/internal-merge.jsonl` (`SeedCorpus: <feed> ingested N patches` log lines of `TestSeedCorpus_StoresOnlyCanonicalEcosystems`) show NVD 1.30 s for 29 patches, MITRE 1.27 s for 39, GHSA 0.77 s for 12, OSV 3.26 s for 68, KEV 0.76 s for 10, MSRC 3.12 s for 3, Red Hat 2.63 s for 5, EPSS 0.01 s. That is 166 merges at about 45 ms each (about 7.5 s) plus about 5.5 s of MSRC and Red Hat limiter waits.

Slowest tests in the parallel phase (duration while running; paused time excluded):

| s | Test |
|---|---|
| 13.55 | `TestRecordActivationAlertEvents_FullPage` (1,000 merges; ran from about 60 s to the end of the run, so it is the parallel phase's long pole) |
| 10.63 | `TestReadCheckCandidates_CPERowsBelowChangeNoAnswer` |
| 9.92 | `TestReadCheckCandidates_CPERowsBelow` |
| 4.45 | `TestReadCheckCandidates_RequestLimitStopsStatement` |
| 2.80 | `TestAlertEventFeed_ConcurrentWritersDoNotDeadlock` |
| 2.35 | `TestDigestCVEs_TotalCountBeyondLimit` (503 `SeedTestCVE` calls) |
| 0.8 to 0.93 | about 40 ordinary tests, each one database clone plus a few statements under the load of 16 to 25 concurrent tests |

CI shards (`.github/workflows/ci.yml` runs `^Test[A-I]` and `^Test[J-Z]`; the `infra` session owns that file). Summed test time from this run: A-I 153.7 s over 281 top-level tests, J-Z 249.4 s over 376. Wall-clock per shard depends on its serial phase: J-Z holds two of the three serial `SeedCorpus` tests (about 28 s plus container start) and the three longest parallel tests; A-I holds one (`TestExecuteDSLQuery_EmptySeverityLists`). Command: `awk -F'\t' 'NR>1 {c=substr($2,5,1); if(c ~ /[A-I]/) a+=$6; else b+=$6} END{print a, b}' tests.tsv` over the report's `tests.tsv`. Static split: 281 and 376 top-level tests (`grep -hoE '^func Test[A-Z]' internal/store/*_test.go \| sed 's/func Test//' \| awk '/[A-I]/{a++} /[J-Z]/{b++} END{print a, b}'` prints 281 377; the second figure counts `TestMain`).

Large fixtures to measure when the log lands (Astra's static read, each confirmed in the source):

- `TestRecordActivationAlertEvents_FullPage` (`alert_event_activation_test.go:265-295`): 1,000 `merge.Ingest` calls through `ingestCVEs` (`:22-29`). The writer checks only that each CVE exists.
- `check_below_test.go:40-98`: a fixture of about 5,400 CPE matches over 135 merges, built by two tests (`:131-137`, `:215-258`); the second also makes 52 candidate reads.
- `TestDigestCVEs_TotalCountBeyondLimit` (`notification_delivery_test.go:1716-1729`): 503 `SeedTestCVE` calls, two statements each.
- Deliberate stress: 600 concurrent event writes (`alert_event_feed_test.go:219-249`), eight concurrent 200-item watchlist replacements (`watchlist_replace_test.go:373-401`), a 100,000-row cancellation read (`check_test.go:612-678`). Not proposed for change without a measurement and a reason the smaller workload still proves the property.

## 3. Fakes and helpers

There are no HTTP, LLM, OIDC or mail fakes in this package. The test doubles are store wrappers: `tracedStore` (`check_test.go`), the hold-and-release helpers around advisory locks (`startHeldCall`, `startRecordMatch` in `alert_rule_test.go`, `replaceMembershipWhilePaused` in `scim_roles_test.go`), and `waitForFeedLockWaiters` (`alert_event_feed_test.go:101-129`), which polls `pg_locks` every 20 ms like `TestDB.WaitForLockWait` polls `pg_stat_activity` every 10 ms.

Helpers duplicated in other packages (command: `grep -rnE "^func <name>\(" --include=*_test.go internal cmd dev migrations`):

| Helper | Here | Copies elsewhere | Note |
|---|---|---|---|
| `strPtr` | `watchlist_test.go:638` | `internal/merge/resolve_test.go:56`, `internal/feed/redhat/adapter_test.go:1249`, `internal/notify/slack_test.go:146` | Go 1.26 `new(expr)` replaces it (`go.mod`: `go 1.27.5`; already used at `internal/api/contract_test.go:329`). No shared helper is needed. |
| `setOrgSuspended` | `alert_event_suspension_test.go:19` | `internal/notify/org_suspension_test.go:23` (same signature), `internal/api/org_suspension_test.go:19` (different signature) | candidate `TestDB.MustSetOrgSuspended` |
| `mustCreateAlertRule` | `alert_rule_test.go:21` | `internal/notify/testhelpers_test.go:17` (same signature and return) | candidate `TestDB.MustCreateAlertRule` |
| `mustCreateNotificationChannel` | `notification_channel_test.go:51` (returns `uuid.UUID, []byte`) | `internal/notify/testhelpers_test.go:32` (returns `uuid.UUID, string`) | same job, different second return; 12 callers here discard it (`alert_rule_channel_test.go`) |
| `countPendingDeliveries` | `notification_delivery_test.go:39` | `internal/notify/dispatcher_test.go:16` (same signature) | candidate `TestDB` method |

`internal/testutil` helpers this package could use more:

- `MustCreateOrg` / `MustCreateUser` are used. There is no `MustCreateOrgMember`: 36 setup calls in this package discard its error (`_ = s.CreateOrgMember(...)` in `org_test.go`, `org_tx_test.go`, `org_tier_test.go`, `apikey_test.go`) and 63 check it by hand; `internal/api` has 6 and 62. Command: `grep -rnE '^\s*_ = [a-zA-Z]+\.CreateOrgMember\(' --include=*_test.go internal cmd` and `grep -rnE 'err :?= [a-zA-Z]+\.CreateOrgMember\(' --include=*_test.go internal cmd`.
- Other discarded setup errors (testing-pitfalls section 16), 13 sites: `alert_rule_test.go:896,934,1153,1157` (`SetAlertRuleStatus`), `alert_rule_test.go:1223` (`ResolveAlertEvent`), `alert_rule_test.go:1385` (`SoftDeleteAlertRule`), `group_test.go:513` (`SoftDeleteGroup`), `jobs_test.go:541-542,564-565` (`ClaimJob`, `CompleteJob`, `FailJob`), `org_tier_test.go:281` (`UpdateOrgTier`), `watchlist_test.go:603` (`DeleteWatchlist`). Command: `grep -rnE '^\s*(_, )*_ :?= (db\|s\|tdb)\.[A-Z][A-Za-z]*\(' internal/store/*_test.go \| grep -v 'Close()\|Rollback'`. In `jobs_test.go` the discarded `ClaimJob` and `CompleteJob` are what puts the job in the state under test: if either fails, `TestHasPendingOrRunningJob_Succeeded` and `_Dead` test a pending job instead.

## 4. Tests that cannot fail, or that a broken implementation still passes

No test asserts only its own fake (static pass and Astra's independent read). Tests that a broken implementation still passes, each read and confirmed:

| Test | Why it cannot catch the defect it names |
|---|---|
| `TestWithBypassTx_SetsSessionVar` (`store_test.go:19-31`) | Calls `HasPendingOrRunningJob` through the superuser pool (`TestDB.Store`), which bypasses RLS whatever `withBypassTx` sets, and discards the result. A `withBypassTx` that never sets `app.bypass_rls` passes. The app-role pool (`TestDB.AppStore`) and a row only bypass can see would test it, for example `AppStore.GetOrgMemberRoleAndStatus` on a seeded membership (`org.go:203-212` uses `withBypassTx` over `org_members`), which also gives that method its first direct test (section 6). |
| `TestInsertAIRequestLog` (`ai_test.go:389-448`) | Inserts three log entries and checks only that each insert returns nil; no row is read back. |
| `TestOrgTx_FailClosed` (`org_tx_test.go:49-73`) | Discards the `CreateOrgMember` error and never checks that `org_members` holds a row before asserting that the app role sees 0. A failed setup passes the "fail-closed" check against an empty table. The test is marked CRITICAL in its comment. |
| `TestListAlertEvents_NoExpandLeavesContextNil`, `TestListAlertEvents_ExpandRuleDeletedRule` (`alert_event_expand_test.go:175-219`) | Assert inside `for _, r := range rows` without checking how many rows came back; the fixture records four events (`:99-104`). A `ListAlertEvents` that returns no rows passes both. |
| `TestUpdateAIUsageTokens`, `TestUpdateAIUsageTokens_AppStoreRLS` (`ai_test.go:102-127`, `:566-...`), `TestInsertAIRequestLog_AppStoreRLS` (`ai_test.go:670-...`) | Assert only `err == nil`. The first says so in its comment ("No direct way to read tokens from store methods, but if no error, the update succeeded"). An update that changes nothing passes. A direct SQL read-back of the token totals and log rows would test them. |
| `TestUpdateAlertRuleRun_WithError` (`alert_rule_test.go:1439-1456`) | Asserts only `err == nil`; the stored status, counts and error message are not read back. |
| `TestSoftDeleteNotificationChannel_Idempotent` (`notification_channel_test.go:704-721`) | Asserts only that both deletes return nil; that the channel is deleted is not read back. |
| `TestExecuteDSLQuery_NegativeLimitClamped` (`dsl_executor_test.go:591-605`) | Seeds one CVE, so any positive effective limit returns 1. The neighbouring limit tests seed 30 and expect 25. |
| `TestRecoveryCode_ConcurrentConsumption` (`mfa_test.go:510-550`) | Discards both `VerifyRecoveryCode` errors. The unused-code count (9) still catches a double consumption; a database error on one side is not reported. Lower priority. |

These are product-test weaknesses, not cost. Each fix strengthens a test, so it goes in its own unit and needs a break test (the defect injected, the test red).

Raw `INSERT INTO cves` in test setup (testing-pitfalls section 7, "Test data must flow through production code paths"): 10 sites, `dsl_executor_test.go:69`, `notification_delivery_test.go:1377,1389,1401,1468,1478,1488,1544,1585,1668` (`grep -rn 'INSERT INTO cves (' internal/store/*_test.go`). `TestDB.SeedTestCVE` (84 uses here) is raw SQL too, but shared and maintained in one place.
- Rows checked in a loop without `t.Run` lose a row silently in a refactor and are invisible to the case-set comparison. `check_test.go:172-178` checks two floors under one name. A heuristic over the package finds 47 top-level tests with a table or `range []...` loop and no `t.Run` (command: `cd internal/store; awk 'function out(){ if(name!="" && tbl && !run) print FILENAME":"start": "name } /^func /{out(); name=""; tbl=0; run=0; if($0 ~ /^func Test/){name=$2; start=FNR}} /\[\]struct *\{\|range \[\]/{tbl=1} /t\.Run\(/{run=1} ENDFILE{out(); name=""}' *_test.go`). Not all of them assert per row; some loop only to build fixtures. The list is in appendix A. A fix PR that touches one of them states its rows before and after (CAMPAIGN section 7).
- Timestamps compared across transactions: `scim_config_test.go:134-145` and `:157-...` sleep 10 ms and then assert `UpdatedAt.After(created.CreatedAt)`, and `cve_fix_first_seen_test.go:92` sleeps 10 ms and asserts a later `first_seen_at` from a later transaction. `now()` is read when each transaction starts, from a clock that has been measured stepping by about 300 ms (testing-pitfalls section 16, "Database clock readings are not ordered across transactions"). These can fail on a correct implementation. They are flake risks, not cost.

## 5. Duplicates

- Four cross-org isolation tests in `alert_rule_channel_test.go:228-337` (`TestBindChannelToRule_CrossOrgIsolation`, `TestUnbindChannelFromRule_CrossOrgIsolation`, `TestListActiveChannelsForFanout_CrossOrgIsolation`, `TestChannelRuleBindingExists_CrossOrgIsolation`) share the same arrange (two orgs, one rule, one channel, one binding) and differ in the call and the assertion. They are not identical. Folding them into one test with four `t.Run` subtests sharing one database saves three clones; it does not remove a duplicate.
- No provably identical test was found in the static pass.

## 6. Placement

Public `*store.Store` methods that no test in `internal/store` calls: 42 of 315 (testing-pitfalls section 7, "Direct tests for every public store method"). 36 of them are called by no test anywhere; most are reached only through HTTP handlers in `internal/api` or through workers, and five have no production caller at all (table below):

`AdminGetDeliveryByID`, `AdminGetOrgByID`, `AdminGetOrgUsage`, `AdminGetUserByID`, `AdminListAuditEntries`, `AdminListDeliveries`, `AdminListOrgs`, `AdminListUsers`, `AdminSuspendOrg`, `AdminUnlockUser`, `AdminUnsuspendOrg`, `AdminUpdateOrgTier`, `ClearForcePasswordReset`, `ConsumePasswordResetToken`, `CountPendingJobs`, `GetCVEVersionRanges`, `GetGroupIfActive`, `GetIdentityByProviderAndUser`, `GetOrgInvitationByID`, `GetOrgMemberRoleAndStatus`, `GetSCIMGroupByDisplayName`, `HasPendingInvitation`, `IsOrgOwner`, `IsUserEnabled`, `ListCVEs`, `ListFeedFetchLogsPaginated`, `ListIdentitiesByProviderAndUsers`, `PauseFeed`, `RecordLoginFailure`, `RecordLoginSuccess`, `RemoveSCIMManagedGroupMember`, `ResumeFeed`, `SetAlertRuleStatusIf`, `UpdateSCIMGroup`, `UpdateUserDisplayName`, `UpdateUserProfile`.

The other six are called directly only from `internal/api` tests: `AdminForcePasswordReset`, `CountRecentEmailVerificationTokens`, `GetLoginLockoutState`, `GetUserAuthStatus`, `RecomputeSCIMRole`, `UpdateUserEmail`.

Command: `grep -hoE '^func \(s \*Store\) [A-Z][A-Za-z0-9_]*' $(ls internal/store/*.go \| grep -v _test.go) \| awk '{print $4}' \| sort -u` for the method list, then for each method `grep -qE "\.$m\(" internal/store/*_test.go` and `grep -rlE "\.$m\(" --include=*_test.go internal cmd`. A method name that also exists on another type would be counted as called; none was checked for that.

This is a coverage gap, not a cost. It is listed for the orchestrator; adding direct tests is new test work under TDD, outside a performance fix unit.

**Reconciled with the `internal/api` inventory (API-19, 34 methods).** API-19 keeps the methods that a non-test file of `internal/api` calls. All 34 are in the 42 above. The other 8 have no caller in `internal/api`:

| Method | Production caller | Note |
|---|---|---|
| `CountPendingJobs` | `internal/worker/pool.go` | worker only; no test anywhere |
| `SetAlertRuleStatusIf` | `internal/alert/evaluator.go` | evaluator only; no direct test anywhere |
| `RecomputeSCIMRole` | none outside tests | tested directly by the seven `TestRoleRecompute_*` tests in `internal/api/scim_roles_test.go` (SD-14) |
| `AdminUpdateOrgTier`, `AdminSuspendOrg`, `AdminUnsuspendOrg`, `GetSCIMGroupByDisplayName`, `ListCVEs` | none (`grep -rlE "\.<Method>\(" --include=*.go internal cmd \| grep -v _test.go` finds only the method's own file) | no caller and no test: possibly dead code. `ListCVEs` also reads through `s.q` with no transaction helper (`cve.go:101-102`; `cves` is global, so no RLS is skipped). For Sam: delete or test. Product decision, not a test fix. |

Methods whose SQL has filtering or pagination that only the HTTP tests reach:

| Method | What the SQL does | Source |
|---|---|---|
| `AdminListOrgs`, `AdminListUsers` | squirrel keyset pagination on `(created_at, id)` with a limit | `admin_org.go:30`, `admin_user.go:32` |
| `AdminListDeliveries` | squirrel status filter plus keyset pagination | `admin_delivery.go:36` |
| `AdminListAuditEntries` | cursor on `(created_at, id)` and filter parameters from `AdminAuditListParams` | `admin_system.go:29-40` |
| `ListFeedFetchLogsPaginated` | per-feed keyset on `(started_at, id)` | `feed.go:215-223` |
| `GetCVEVersionRanges` | reads two child tables for one CVE | `cve.go:86` |
| `RecordLoginFailure`, `RecordLoginSuccess`, `GetLoginLockoutState` | failure count and lockout window computed in SQL (`CASE`, `COALESCE`) | `queries/auth.sql` |

For these, a direct test checks what a handler test cannot isolate: page boundaries and tie-breaks on equal timestamps, each filter alone, an empty page, and the lockout threshold and window edges. The others are single-row reads and updates, for which a direct test is one call and a read-back.

**Proposed unit, new coverage (for Sam before assignment): U-store-7 "direct tests for store methods reached only through HTTP".** 37 methods: the 34 of API-19 plus `CountPendingJobs`, `SetAlertRuleStatusIf` and `RecomputeSCIMRole` (the last by moving or duplicating the `internal/api` tests, with the `api` session). Size estimate: about 45 test functions (one per simple method, three to five subtests for each paginated or lockout method), about 1,200 to 1,500 lines, in new files (`admin_org_test.go`, `admin_user_test.go`, `admin_delivery_test.go`, `admin_system_test.go`, `auth_lockout_test.go`, and additions to `feed_test.go`, `cve_test.go`, `group_test.go`, `scim_groups_test.go`, `org_test.go`, `password_reset_test.go`, `email_verification_test.go`). About 45 more database clones in the parallel phase, estimated under 2 s of package wall-clock. Best split into three PRs by file group: admin list methods; auth, lockout, password reset and email verification; org, group, SCIM, feed and CVE. It does not depend on a new helper, but H-2 (`MustCreateOrgMember`) would shorten its setup. Under TDD each new test is first shown to fail against a broken method (the break test), since the methods already exist.

**Decided by the orchestrator (2026-12-14, Sam away overnight; recorded in `DECISIONS.md`):** the first PR of U-store-7 adds direct tests for the nine methods in the table above (`AdminListAuditEntries`, `AdminListDeliveries`, `AdminListOrgs`, `AdminListUsers`, `ListFeedFetchLogsPaginated`, `GetCVEVersionRanges`, `RecordLoginFailure`, `RecordLoginSuccess`, `GetLoginLockoutState`), in new test files only. This inventory confirms the list: each of the nine is in API-19 and has no call in `internal/store/*_test.go`. Left for a later coverage pass, the other 25 methods of API-19: `AdminForcePasswordReset`, `AdminGetDeliveryByID`, `AdminGetOrgByID`, `AdminGetOrgUsage`, `AdminGetUserByID`, `AdminUnlockUser`, `ClearForcePasswordReset`, `ConsumePasswordResetToken`, `CountRecentEmailVerificationTokens`, `GetGroupIfActive`, `GetIdentityByProviderAndUser`, `GetOrgInvitationByID`, `GetOrgMemberRoleAndStatus`, `GetUserAuthStatus`, `HasPendingInvitation`, `IsOrgOwner`, `IsUserEnabled`, `ListIdentitiesByProviderAndUsers`, `PauseFeed`, `RemoveSCIMManagedGroupMember`, `ResumeFeed`, `UpdateSCIMGroup`, `UpdateUserDisplayName`, `UpdateUserEmail`, `UpdateUserProfile`; and the three outside API-19 (`CountPendingJobs`, `SetAlertRuleStatusIf`, `RecomputeSCIMRole`) plus the five with no caller, which wait for Sam.

## 7. Findings

Ranked by cost. Costs marked "est." are static estimates until the baseline log is read.

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| SD-1 | performance | 48.5 s of the package's 76.3 s: the whole serial phase is three `SeedCorpus` runs (18.9, 13.8, 15.9 s), each 166 merges plus about 5.5 s of limiter waits. With one seed per binary and the three tests parallel, the expected package time is about 30 s (container start, one seed overlapping the 25 s parallel phase). | `check_test.go:438-497`, `dsl_executor_test.go:323-400`; `internal/testutil/seedcorpus.go:184` (`t.Setenv`) | Seed the corpus once per test binary into a second template database and let these tests clone it (helper request H-1), then make them parallel. Interim without a helper: none in this package. | `check_test.go`, `dsl_executor_test.go` (after H-1) | Low: the three tests only read the corpus |
| SD-2 | performance | about 40 ordinary tests take 0.8 to 0.9 s each in the parallel phase, most of it one clone plus two pools under load; 652 clones in all (Astra's count, two in tables). Saving per shared database is not measured. | `NewTestDB(` count, section 1 | Measure first. If clone and pool setup is a large share, a shared database per group of tests that write disjoint orgs is possible, but most store tests count rows in global or per-org tables, so a shared database needs per-test review. Not proposed until measured. | many | High if done broadly: hidden coupling between tests |
| SD-3 | helper | 36 discarded `CreateOrgMember` errors here, 6 in `internal/api`; 63 + 62 hand-checked calls | section 3 | `TestDB.MustCreateOrgMember` (helper request H-2), then use it | `org_test.go`, `org_tx_test.go`, `org_tier_test.go`, `apikey_test.go` and the hand-checked sites | Low |
| SD-4 | cannot-fail | 13 discarded setup errors that set the state under test | section 3 | Check each error (`t.Fatalf`), no helper needed | `alert_rule_test.go`, `group_test.go`, `jobs_test.go`, `org_tier_test.go`, `watchlist_test.go` | Low |
| SD-5 | flake | 3 tests compare timestamps from separate transactions after a 10 ms sleep | `scim_config_test.go:134,157`, `cve_fix_first_seen_test.go:92` | Keep the ordering assertion, and make it independent of clock steps: backdate the baseline row deterministically (for example set `created_at`, `updated_at` or `first_seen_at` an hour into the past with SQL before the update), then assert the later value is after it. Replacing `After` with `!=` would weaken the test and is not proposed. | `scim_config_test.go`, `cve_fix_first_seen_test.go` | Low |
| SD-6 | helper | 5 helpers duplicated with `internal/notify` and others | section 3 table | `strPtr` → `new(expr)`; `mustCreateAlertRule`, `setOrgSuspended`, `countPendingDeliveries` → `TestDB` methods (helper request H-3) | `watchlist_test.go`, `alert_rule_test.go`, `alert_event_suspension_test.go`, `notification_delivery_test.go`, `notification_channel_test.go`, `alert_rule_channel_test.go` | Low |
| SD-7 | performance | about 0.1 s: one clone in the serial phase | `timeout_test.go:14` | Add `t.Parallel()` | `timeout_test.go` | Low |
| SD-8 | placement | 36 public methods with no direct test anywhere, 6 tested directly only in `internal/api`; 5 of the 42 have no production caller | section 6 (reconciled with API-19) | New coverage, unit U-store-7 (Sam decides); the 5 uncalled methods: Sam decides delete or test | new test files in `internal/store` | Low |
| SD-9 | inconsistency | rows checked in loops without `t.Run`: at most 47 tests | appendix A | No change by itself. Any fix PR that touches one wraps rows in named subtests and states rows before and after. | as touched | Low |
| SD-10 | cannot-fail | 2 tests on the RLS bypass and fail-closed paths pass against a broken implementation | `store_test.go:19-31`, `org_tx_test.go:49-73` (section 4) | Use `AppStore` and a row only bypass can see; check the membership setup and assert the superuser sees the row first. For Sam: both guard tenant isolation. | `store_test.go`, `org_tx_test.go` | Low; break test: remove the `SET LOCAL` in `withBypassTx` |
| SD-11 | cannot-fail | 9 tests assert only `err == nil` or loop over possibly empty rows, plus one that discards concurrent errors | `alert_event_expand_test.go:175-219`, `ai_test.go:102,389,566,670`, `alert_rule_test.go:1439`, `notification_channel_test.go:704`, `dsl_executor_test.go:591`, `mfa_test.go:510` (section 4) | Read back the stored state; assert the row count before the loop; seed 30 CVEs for the negative-limit case; record both `VerifyRecoveryCode` errors | those files | Low |
| SD-12 | performance | the parallel phase's long poles: `TestRecordActivationAlertEvents_FullPage` 13.6 s (1,000 merges), the two `CPERowsBelow` tests 10.6 and 9.9 s, `TestDigestCVEs_TotalCountBeyondLimit` 2.4 s. After SD-1 the parallel phase (25 s) is the package's critical path, and `FullPage` alone sets about half of it. | section 2 "Large fixtures" | Existence-only bulk seeding (helper request H-4) for `FullPage` only: the digest test needs status, severity, exact timestamps and a sent-version exclusion (`notification_delivery_test.go:1723-1744`), so it is not part of this. One shared fixture for the two `check_below` tests, keeping the second test's extra records. The savings of `FullPage` and `CPERowsBelow` overlap in time (both end near the package end), so they cannot be added. | `alert_event_activation_test.go`, `check_below_test.go` | Medium: keep every count and assertion; H-4 must not change `merge.Ingest`, which owns its transaction (`internal/merge/pipeline.go:77-82`) |
| SD-13 | inconsistency | 10 raw `INSERT INTO cves` setup sites | section 4 | `SeedTestCVE` where it can express the row; keep raw SQL where the test needs a NULL `SeedTestCVE` cannot write, with a comment | `dsl_executor_test.go`, `notification_delivery_test.go` | Low |
| SD-14 | placement | 7 `TestRoleRecompute_*` tests in `internal/api/scim_roles_test.go:67-230` call store methods without HTTP | Astra's read; `api` session's file | Lead for the `api` session: move to `internal/store` if they need nothing from `internal/api` | none here | n/a |

## 8. Proposed fix units

Units are grouped in waves. Within a wave no two units of the whole area share a file; a later-wave unit may touch a file of an earlier-wave unit only after that unit has merged. Wave 1 needs no new helper; wave 2 needs the named helper on `origin/dev`.

| Unit | Wave | Findings | Files | Depends on |
|---|---|---|---|---|
| U-store-1 "discarded setup errors, clock-independent timestamps, pointer helpers" | 1 | SD-4 (all 13 sites), SD-5, SD-7, `TestUpdateAlertRuleRun_WithError` from SD-11, `strPtr` from SD-6 | `alert_rule_test.go`, `group_test.go`, `jobs_test.go`, `org_tier_test.go`, `watchlist_test.go`, `saved_search_test.go`, `watchlist_replace_test.go`, `timeout_test.go`, `scim_config_test.go`, `cve_fix_first_seen_test.go` | nothing. `strPtr` is called from `watchlist_test.go` (20), `watchlist_replace_test.go` (5) and `saved_search_test.go` (1), so it moves with all three; `watchlist_replace_test.go` may be changed by the API contract work (PR #335): start after #335 merges, or leave `strPtr` for later. |
| U-store-5 "store tests that a broken implementation passes" | 1 | SD-10, SD-11 except the `alert_rule_test.go` and `dsl_executor_test.go` cases | `store_test.go`, `org_tx_test.go` (`TestOrgTx_FailClosed` only), `ai_test.go`, `notification_channel_test.go`, `alert_event_expand_test.go`, `mfa_test.go` | nothing; a break test per strengthened test. `alert_event_expand_test.go` is in PR #335: start after it merges. |
| U-store-2 "corpus readers share one seeded template" | 2 | SD-1, the negative-limit case of SD-11, the `dsl_executor_test.go` site of SD-13 | `check_test.go`, `dsl_executor_test.go` | H-1 |
| U-store-3 "MustCreateOrgMember and shared TestDB builders" | 2 | SD-3, SD-6 except `strPtr`, the `notification_delivery_test.go` sites of SD-13 | `org_test.go`, `org_tx_test.go`, `org_tier_test.go`, `apikey_test.go`, `alert_rule_test.go`, `alert_event_suspension_test.go`, `notification_delivery_test.go`, `notification_channel_test.go`, `alert_rule_channel_test.go` | H-2, H-3; after U-store-1 and U-store-5 (shared files) |
| U-store-6 "long-pole fixtures in the parallel phase" | 2 | SD-12 | `alert_event_activation_test.go`, `check_below_test.go` | H-4 |
| U-store-7 "direct tests for store methods reached only through HTTP" | new coverage, for Sam | SD-8 | new files (section 6) | nothing |

Files held by other sessions' open PRs to `dev` on 2026-12-14 (`gh pr list --base dev --state open --json number,title,files`): `alert_event_expand_test.go` (PR #335, watchlist contract work; U-store-5 waits for it), `alert_event_feed_test.go` (PR #332; no unit here touches it), and production files `alert_rule.go`, `cve.go`, `watchlist.go`, `queries/watchlist.sql`. Recheck before each unit starts.

Helper requests for the `infra` session that this package needs: H-1, H-2, H-3, H-4, H-6. The area's full list, with what each does, the call sites it replaces and the expected saving, is in `inventory-internal-feed.md` section 9.

## Appendix A. Tests with a row loop and no `t.Run` (heuristic)

`admin_delivery_test.go:47 TestAdminBulkRetryFailed_TwoAlertBatchesFailed`, `alert_event_activation_test.go:99 TestRecordActivationAlertEvents_MatchesPerEventPath`, `alert_event_feed_test.go:134 TestAlertEventFeed_WritersTakeFeedLock`, `:294 TestListAlertEvents_AscendingPagesInFeedOrder`, `:383 TestListAlertEvents_AscendingResumesAfterDeletedPosition`, `alert_rule_test.go:392 TestRecordAlertEvent_NewKeyInsertsEvent`, `:437 TestRecordAlertEvent_ResolvedEventReopens`, `:1286 TestListAlertEvents_SinceCountsMostRecentFire`, `apikey_test.go:461 TestCreateAPIKey_StoresScope`, `check_below_test.go:215 TestReadCheckCandidates_CPERowsBelowChangeNoAnswer`, `:394 TestReadCheckCandidates_CPERowsBelowNeverReadMore`, `check_test.go:160 TestReadCheckCandidates_CPEPrefixOverIndexLength`, `:299 TestReadCheckCandidates_CNANearEverySpelling`, `:362 TestReadCheckCandidates_StatusEnrichmentAndFeeds`, `:498 TestReadCheckCandidates_KeyLimit`, `cve_fix_first_seen_test.go:122 TestCVEFixFirstSeen_DeletedWithCVE`, `cve_test.go:419 TestSearchCVEs_KEVRansomwareUseFilter`, `dsl_executor_settings_test.go:16 TestExecuteDSLQuery_RunsUnderRuleQuerySettings`, `dsl_executor_test.go:323 TestExecuteDSLQuery_EmptySeverityLists`, `feed_test.go:100 TestListFeedSyncStates_OrderedByName`, `fix_status_test.go:66 TestFixStatusSourceNames_MatchTheMerge`, `group_test.go:144 TestAddGroupMember_Eligibility`, `:221 TestAddGroupMemberSCIMManaged_RequiresOrgMembership`, `:267 TestAddGroupMemberSCIMManaged_RequiresSCIMGroupMembership`, `:312 TestListGroupMembers_OmitsUsersWithoutOrgMembership`, `notification_delivery_test.go:647 TestUpsertResolutionDelivery_BatchesApartFromAlerts`, `:1526 TestDigestCVEs_StatusFilter`, `:1569 TestDigestCVEs_SeverityMatchesStoredCase`, `:1645 TestDigestCVEs_SortOrder`, `:1716 TestDigestCVEs_TotalCountBeyondLimit`, `:1846 TestClaimPendingDeliveries_ClaimedAtIsStoredAttemptTime`, `:2043 TestRecordChunkSent_RefusesMismatchedProgress`, `org_member_removal_test.go:52 TestRemoveOrgMember_DeletesGroupMemberships`, `:153 TestAddSCIMGroupMember_RequiresOrgMembership`, `org_test.go:520 TestListUserOrgs_LeavesOutDeactivatedMemberships`, `retention_test.go:16 TestCleanupCveRawPayloads`, `:57 TestCleanupFeedFetchLog`, `:86 TestCleanupAlertEvents_OrgFilter`, `:157 TestCleanupAlertEvents_AgesFromLastFire`, `:403 TestCleanupNotificationDeliveries_OrgFilter`, `:479 TestCleanupAuditLog_OrgFilter`, `:550 TestCleanupJobQueue_StatusFilter`, `:766 TestCleanupSecurityEvents`, `scim_roles_test.go:176 TestUpdateSCIMGroupMappingAndSetRoles`, `:396 TestDeleteSCIMGroupAndSetRoles_WaitsForAddInProgress`, `:472 TestUpdateSCIMGroupMappingAndSetRoles_OneTransaction`.
