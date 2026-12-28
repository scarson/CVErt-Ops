# Inventory: `internal/testutil` and helpers shared across packages

Area `infra`, test-suite audit of 2026-12-14. Audited commit: `origin/dev` at `36c52358`. Campaign rules: `CAMPAIGN.md` in this directory, in the orchestrator's worktree. Every count is followed by the command that produced it, run from the repository root with `web/dist` present. Commands that write to the scratch file `helper-sites.txt` are given in full in section 2.

Related files in this directory: `inventory-db-lifecycle.md` (where database setup time goes), `inventory-seedcorpus.md` (the corpus helper and the recommended corpus template), `inventory-ci.md` (the CI workflow), `inventory-docker.md` (the Compose test).

## 1. Shape of the package

| What | Count | Command |
|---|---|---|
| Source files (non-test) | 12 | `ls internal/testutil/*.go \| grep -vc _test.go` |
| Test files | 6 (`goldenserver_test.go`, `main_test.go`, `owner_test.go`, `postgres_test.go`, `ryuk_test.go`, `seedcorpus_test.go`) | `ls internal/testutil/*_test.go` |
| Top-level tests | 14 | `grep -n 'func Test' internal/testutil/*_test.go` (15 lines, one is `TestMain`); the same 14 in `baseline/go-test-list.txt` |
| Tests that call `t.Parallel` | 3 (`TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup`, `TestStartCluster_RemovesContainerThatFailsToStart`) | `grep -n 't.Parallel' internal/testutil/*_test.go` |
| Lines of Go | 2,227 | `wc -l internal/testutil/*.go` |

### The package's own tests and what they cost

| Test | What it starts | Serial? | Cost |
|---|---|---|---|
| `TestNewTestDB_IsolatedDatabasesShareOneCluster` (`postgres_test.go:17`) | the shared container (first caller) and two clones | parallel | container start plus migration when it is first |
| `TestNewTestDB_DropsDatabaseAtCleanup` (`postgres_test.go:68`) | two clones | parallel | two clones |
| `TestStartCluster_RemovesContainerThatFailsToStart` (`postgres_test.go:94`) | a second Postgres container whose wait strategy cannot succeed | parallel | one container start plus the 5 s startup timeout (`postgres_test.go:101`) |
| `TestCheckRunner_RequiresRun` (`postgres_test.go:129`) | nothing | serial: it flips the package-level `runActive` flag, so it must not run beside a `NewTestDB` caller | microseconds |
| `TestOwnerAlive`, `TestOrphaned` (`owner_test.go:31,49`) | a short-lived copy of the test binary (`exitedPID`, `owner_test.go:21`) | serial, no reason recorded | under a second |
| `TestAlreadyRemoved_RecognisesGoneAndInProgress` (`owner_test.go:102`) | calls the Docker daemon directly | serial, no reason recorded | under a second |
| `TestRemoveOrphanedContainers` (`owner_test.go:128`) | three `postgres:18-alpine` containers created but not started, through `createLabelled` (`owner_test.go:73-82`), and a sweep | serial, no reason recorded | three container creations, inspections and removals |
| `TestRyuk_ReapsOrphanedContainers` (`ryuk_test.go:26`) | `go build` of `testdata/ryuk_crash_helper`, one container, then polls up to 30 s for Ryuk to remove it | serial | the build plus up to 30 s. Skipped in CI, where `TESTCONTAINERS_RYUK_DISABLED=true` (`.github/workflows/ci.yml:138`) |
| `TestSeedCorpus` (`seedcorpus_test.go:11`) | one clone and a full corpus seed | serial, because `SeedCorpus` calls `t.Setenv` (`seedcorpus.go:184`) | one corpus seed: 19.42 s here, container start included; 13 to 37 s per call elsewhere (`inventory-seedcorpus.md`) |
| `TestGoldenServer_ServesFixtureFiles`, three `TestURLRewriteTransport_*` (`goldenserver_test.go`) | `httptest` servers | serial, no reason recorded | milliseconds |

Package time: 93 s on 2026-11-03 (`dev/implementation-log/2026-11-03T0722Z-test-containers-owner-liveness-sweep-and-start-failure-cleanup.md`), 27.2 s in CI with `-race` and Ryuk disabled (CI run 48423949942, 2026-12-09, `gh run view 48423949942 --log \| grep 'internal/testutil'`), 46.2 s in the local baseline (`test-timing-report --kind go` over `baseline/internal-testutil.jsonl`).

Baseline durations, in run order (serial tests run first; the three parallel tests were paused 37.4 s waiting for them):

| Test | Seconds | Note |
|---|---|---|
| `TestOwnerAlive`, `TestOrphaned` (7 cases), `TestAlreadyRemoved_RecognisesGoneAndInProgress` | 0.15 together | |
| `TestRemoveOrphanedContainers` | 1.60 | |
| `TestCheckRunner_RequiresRun`, four golden-server tests | 0.15 together | |
| `TestRyuk_ReapsOrphanedContainers` | 17.85 | ran: Ryuk is on locally |
| `TestSeedCorpus` | 19.42 | the binary's first `NewTestDB`, so container start (about 5 s) is included |
| `TestStartCluster_RemovesContainerThatFailsToStart` | 6.30 | parallel |
| `TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup` | 0.33, 0.34 | parallel |

So 37.3 of the package's 46.2 s are its two serial container tests. The orchestrator's 49 s wall-clock for the package is this 46.2 s plus building the test binary, and its mean of 1.01 tests in flight follows from the same fact: for 37 s one serial test runs while the rest wait. `TestSeedCorpus` becomes parallel with unit 1 below. `TestRyuk_ReapsOrphanedContainers` is serial only because it does not call `t.Parallel`; it builds a helper binary and waits for Ryuk, and running it beside the parallel tests would overlap its 18 s with theirs (finding INFRA-12, together with `TestRemoveOrphanedContainers`). Making `TestRemoveOrphanedContainers` parallel needs care beyond the sweep's own safety rules (`docs/testing/testcontainers-leftover-containers.md`, "Safe with concurrent test runs"): another binary's sweep, or the package's own first `OwnerOption` call, can remove its deliberately dead-owner container before the test's own sweep runs (`owner_test.go:134-150`, `owner.go:52-56`), and the test would still pass. A related defect in both container tests: they treat any inspection error as "the container is gone" (`ryuk_test.go:70-76,84-89`, `owner_test.go:86-95`), so a transient daemon error makes the removal assertion pass (INFRA-26). Neither touches `runActive`, the one piece of package state that `TestCheckRunner_RequiresRun` changes, which is why that test must stay serial.

## 2. Exported helpers and their call sites

Call sites per package outside `internal/testutil`'s own source files, counted by:

```bash
grep -rnoE '(testutil\.|\.)(Run|NewTestDB|MustCreateOrg|MustCreateUser|MustCreateGroup|MustGetCVE|SeedTestCVE|ClaimUntilDeliveriesAttempted|ClaimDeliveryWhenDue|WaitForLockWait|SeedCorpus|GoldenPatch|GoldenAdvisory|NewGoldenServer|NewURLRewriteTransport|URLRewriteTransport|CaptureDefaultLog|NewMockOIDC|SetNonce|NewTestSMTP|OwnerOption|RandomText|SeedCVEOpts|JSONRecords)\b' \
  --include='*.go' --exclude-dir=node_modules --exclude-dir=.claude --exclude-dir=prototypes . \
  | grep -v '^./internal/testutil/[a-z_]*\.go:[0-9]*:\.' \
  | awk -F: '{n=split($1,p,"/"); d=p[2]; for(i=3;i<n;i++) d=d"/"p[i]; h=$3; sub(/^(testutil)?\./,"",h); c[h" "d]++} END{for(k in c) print k, c[k]}' | sort > helper-sites.txt
```

`NewTestDB` is counted separately (`grep -rcE 'NewTestDB\(' --include='*_test.go' ... \| awk` by directory), and `Run` by `grep -rlE 'testutil\.Run\(m\)|os\.Exit\(Run\(m\)\)' --include='*_test.go'`. Method names such as `SetNonce` and `JSONRecords` are matched with a leading `.`, so a same-named method of another type would be counted too; none was found on inspection.

| Helper | File | What it does | Call sites by package | Total |
|---|---|---|---|---|
| `Run(m)` | `postgres.go:82` | runs the tests, then terminates the shared container | `TestMain` in 16 packages (`cmd/cvert-ops`, `internal/{alert,api,audit,doctor,feed/epss,feed/generic,ingest,merge,notify,retention,secure,store,testutil,worker}`, `migrations`) | 16 |
| `NewTestDB(t)` | `postgres.go:118` | clones the migrated template into a new database, opens a superuser pool and an app-role pool (static call sites; loops and shared fixture constructors make the run-time count different) | api 800, store 649, alert 85, merge 79, notify 73, ingest 28, cmd/cvert-ops 23, retention 14, migrations 10, feed/epss 8, audit 7, doctor 6, testutil 5, secure 5, feed/generic 4, worker 1 | 1,797 |
| `TestDB.MustCreateOrg` | `must.go:14` | `CreateOrg` or `t.Fatalf` | store 388, notify 44, api 22, retention 11, alert 4, migrations 2, cmd/cvert-ops 1 | 472 |
| `TestDB.MustCreateUser` | `must.go:24` | `CreateUser` or `t.Fatalf` | store 130, api 45, cmd/cvert-ops 1, migrations 1 | 177 |
| `TestDB.SeedTestCVE` + `SeedCVEOpts` | `seed.go:31` | inserts a CVE row and its FTS row by raw SQL, with a fake `material_hash` unless the caller sets one | `SeedTestCVE`: store 84, api 32, notify 7, alert 2; `SeedCVEOpts`: store 56, notify 7, api 6, alert 1 | 125 calls |
| `TestDB.MustCreateGroup` | `must.go:34` | `CreateGroup` or `t.Fatalf` | store 28, api 17 | 45 |
| `TestDB.WaitForLockWait` | `lockwait.go:31` | polls `pg_stat_activity` until a named statement waits on a lock | store 26, api 5, cmd/cvert-ops 1 | 32 |
| `GoldenPatch` / `GoldenAdvisory` | `seedcorpus.go:114,121` | runs one feed's adapter over its golden fixtures and returns one patch | `GoldenPatch`: merge 10, api 6, alert 3, migrations 1; `GoldenAdvisory`: merge 2 | 22 |
| `SeedCorpus` | `seedcorpus.go:41` | runs seven adapters and EPSS over the golden fixtures through `merge.Ingest` | alert 9, api 4, store 3, merge 2, testutil 1 | 19 calls (the README's 20 includes the definition) |
| `MustGetCVE` | `must.go:44` | `GetCVE` or `t.Fatalf` | merge 17 | 17 |
| `CaptureDefaultLog` | `logcapture.go:91` | replaces the default slog logger for one serial test | api 15, merge 1 | 16 |
| `NewMockOIDC` + `SetNonce` | `mock_oidc.go:48` | OIDC provider: discovery, JWKS, RS256-signed ID tokens | `NewMockOIDC`: api 14 (`oauth_oidc_test.go` 12, `disabled_account_test.go` 1, `provider_sign_in_test.go` 1); `SetNonce`: api 12 | 14 |
| `ClaimDeliveryWhenDue` | `delivery_claims.go:58` | repeats a claim until one delivery is due | notify 7, store 5 | 12 |
| `NewURLRewriteTransport` | `goldenserver.go:38` | rewrites a fixed upstream base URL to a test server | feed/epss 3, feed/{ghsa,kev,mitre,msrc,nvd,osv,redhat} 1 each, alert 1, api 1, migrations 1, testutil's own tests 3 (`seedcorpus.go` calls it 8 more times, not counted) | 16 |
| `RandomText` | `randomtext.go:19` | incompressible text for btree row-limit tests | merge 8, store 1 | 9 |
| `CapturedLog.JSONRecords` | `logcapture.go:53` | the records of one test, selected by an attribute | api 4, merge 1 | 5 |
| `NewTestSMTP` | `smtp.go:23` | starts an Inbucket container, one per call | notify 2, api 1 (inside `newEmailVerificationServerWithSMTP`, called at `auth_email_verification_test.go:217,329` and `disabled_account_test.go:258`) | 3 |
| `ClaimUntilDeliveriesAttempted` | `delivery_claims.go:35` | repeats a claim until no due delivery is unattempted | notify 1, store 1 | 2 |
| `OwnerOption` | `owner.go:52` | owner labels, and the orphan sweep on the binary's first call from any container-starting path (Postgres, SMTP or `docker`) | docker 1 (`docker/compose_test.go:488`) | 1 |
| `NewGoldenServer` | `goldenserver.go:16` | `http.FileServer` over a directory | none outside the package's own tests (4) | 0 |
| `URLRewriteTransport` (type) | `goldenserver.go:28` | the transport behind `NewURLRewriteTransport` | used only through the constructor | 0 direct |
| `TestDB.URL`, `TestDB.AppURL`, `TestSMTP.WebURL` | fields | connection strings | not counted | — |

### Unused or nearly unused

- `NewGoldenServer` has no caller outside its own test. Every golden test and `SeedCorpus` builds its own handler, because each feed needs a different routing rule (paged NVD responses with a fixed `Date` header, MSRC's `changes.csv` plus CSAF files, Red Hat's list plus detail files). Recommendation: leave it; deleting it is out of scope (no product value, and the campaign does not delete code that is not a test without a reason). Listed for Sam in INFRA-14.
- `OwnerOption` is exported for one caller in another package (`docker`). It is the right shape for that caller.
- `ClaimUntilDeliveriesAttempted` has two callers. It is the documented remedy for a clock-order flake (`dev/testing-pitfalls.md` section 16, "Database clock readings are not ordered across transactions"), so the low count is not a defect.

### A helper that contradicts the documented rule

`TestDB.SeedTestCVE` (`seed.go:31`) inserts `cves` rows by raw SQL with `material_hash = "hash-" + cveID` and writes no child-table rows. `CLAUDE.md` ("Do NOT seed CVE test data with raw SQL inserts") and `dev/testing-pitfalls.md` section 7 ("Test data must flow through production code paths") forbid exactly this. It has 125 call sites (store 84, api 32, notify 7, alert 2). `internal/alert` has its own raw-SQL copy, `insertCVE` and `insertCVEWithEPSS` (`internal/alert/evaluator_test.go:87,214`, 50 calls: 52 matches of `grep -rcE '\binsertCVE(WithEPSS)?\(' --include='*_test.go' internal/alert` minus the two definitions), and raw `INSERT INTO cves` appears 18 times in 6 test files, `evaluator_test.go` included (`grep -rcE 'INSERT INTO cves\b' --include='*_test.go'`). The rule and the helper disagree. Moving 175 call sites to the merge pipeline is not a fix the audit should make on its own: many of these tests need a specific CVE shape that a hand-built `CanonicalPatch` through `merge.Ingest` would give, at a cost per call. Finding INFRA-9 asks Sam to decide whether the rule or the helper changes.

## 3. Reverse view: helpers defined more than once outside `internal/testutil`

### Same name, found by the campaign's command

```bash
grep -rhoE '^func ([a-z][A-Za-z0-9_]*)\(' --include='*_test.go' --exclude-dir=node_modules --exclude-dir=.claude --exclude-dir=prototypes . \
  | sed -E 's/^func ([^(]*)\(/\1/' | sort | uniq -c | awk '$1>1' | sort -k1,1nr
```

Locations from `grep -rnE '^func (<names>)\(' --include='*_test.go' ...`.

| Name | Copies | Locations | Same job? | Verdict |
|---|---|---|---|---|
| `strPtr` | 4 | `internal/feed/redhat/adapter_test.go:1249`, `internal/merge/resolve_test.go:56`, `internal/notify/slack_test.go:146`, `internal/store/watchlist_test.go:638` | yes | no helper: use the built-in `new(expr)` (below) |
| `boolPtr` | 2 | `internal/api/cves_test.go:574`, `internal/merge/resolve_test.go:62` | yes | same |
| `floatPtr` | 2 | `internal/api/cves_test.go:573`, `internal/feed/redhat/adapter_test.go:1248` | yes | same |
| `countPendingDeliveries` | 2 | `internal/notify/dispatcher_test.go:16`, `internal/store/notification_delivery_test.go:39` | yes, byte-identical bodies | move to `testutil`: `(*TestDB).CountPendingDeliveries(t, ctx, ruleID, chanID) int` |
| `mustCreateAlertRule` | 2 | `internal/notify/testhelpers_test.go:17`, `internal/store/alert_rule_test.go:21` | yes, byte-identical bodies | move to `testutil`: `(*TestDB).MustCreateAlertRule(t, ctx, orgID, name) *store.AlertRuleRow` |
| `readSentinel` | 2 | `cmd/cvert-ops/rotate_test.go:119`, `internal/store/encryption_sentinel_test.go:28` | yes, same query, different variable and message | move to `testutil`: `(*TestDB).ReadEncryptionSentinel(t, ctx) []byte` |
| `setOrgSuspended` | 3 | `internal/store/alert_event_suspension_test.go:19` (`AdminPatchOrg`), `internal/notify/org_suspension_test.go:23` (raw `UPDATE organizations SET suspended_at`), `internal/api/org_suspension_test.go:19` (`AdminPatchOrg`, takes the api `securityFixture`) | the same job by two routes | move to `testutil`: `(*TestDB).SetOrgSuspended(t, ctx, orgID, suspended bool)` through `AdminPatchOrg`; the notify copy's raw `UPDATE` bypasses the store method that production uses, which is an inconsistency (INFRA-7) |
| `mustCreateNotificationChannel` | 2 | `internal/notify/testhelpers_test.go:32` (through `notify.CreateChannel`, returns the plaintext secret), `internal/store/notification_channel_test.go:51` (store method, returns ciphertext) | different layers, different results | keep both: `notify.CreateChannel` is defined in a test file (`internal/notify/signing_secret_helpers_test.go:27`), so no other package can call it, and `testutil` importing `internal/notify` would be a cycle for `notify`'s internal tests (`internal/notify/main_test.go:3,12-13`) |
| `countRows` | 2 | `internal/alert/dryrun_unsaved_rule_test.go:18` (whole table, `*sql.DB`), `internal/merge/version_ranges_integration_test.go:20` (rows of one CVE) | different | keep |
| `assertSameJSON` | 2 | `migrations/scrub_channel_headers_test.go:200`, `internal/api/check_test.go:633` | different signatures and checks | keep |
| `compileRule` | 2 | `internal/alert/dsl/dsl_test.go:602`, `internal/alert/dryrun_lookback_test.go:404` | different arguments | keep (alert-notify area) |
| `countsOf` | 3 | `internal/api/check_integration_test.go:1118` (`CheckCounts`), `internal/check/evaluate_test.go:268` and `internal/store/check_below_test.go:412` (both `check.Counts`) | the check and store copies do one job on one type | keep: one-line helpers in two packages; `testutil` sharing a `check` type helper would add an import for one line |
| `captureWarnings` | 2 | `internal/feed/mitre/walk_test.go:393`, `internal/feed/epss/adapter_test.go:206` | different targets | keep |
| `cveIDs` | 2 | `internal/feed/generic/csaf_walk_test.go:119`, `internal/feed/mitre/walk_test.go:117` | yes | keep: `testutil` imports `internal/feed/mitre` (`seedcorpus.go:23`), so `mitre`'s internal tests cannot import `testutil` |
| `decodeCursor` | 2 | `internal/feed/mitre/walk_test.go:125`, `internal/feed/osv/changes_test.go:116` | each decodes its own package's `Cursor`, two distinct exported types (`internal/feed/mitre/adapter.go:41`, `internal/feed/osv/changes.go:37`) | keep |
| `fetchGolden` | 3 | `internal/feed/{nvd,mitre,redhat}/golden_test.go` | same job as `seedcorpus.go`'s `fetch<Feed>Golden` | see "golden servers" below |
| `newTestAdapter` | 3 | `internal/feed/{redhat,mitre,osv}/adapter_test.go` | each builds its own package's adapter | keep (cycle, as for `cveIDs`) |
| `newArchiveServer` | 2 | `internal/feed/archive_test.go:59`, `internal/feed/mitre/walk_test.go:82` | yes | keep: `testutil` imports `internal/feed` and `internal/feed/mitre` |
| `mustTime` | 2 | `internal/fixstatus/assemble_test.go:22-28` (panics), `internal/feed/generic/index_test.go:11-18` (`t.Fatalf`) | similar, with different parsing and error handling | keep |

**Pointer helpers.** Thirteen top-level pointer-to-value helpers are defined in test files, in six packages (api, check, feed/redhat, merge, notify, store): the eight in the table above plus `strRef` (`internal/api/cves_test.go:1030`), `f64Ptr` (`internal/merge/resolve_test.go:59`), `ptr` (`internal/notify/render_test.go:11`, `float64` only) and generic `ptr[T any]` (`internal/check/advisory_test.go:144`, `internal/store/alert_event_expand_test.go:20`) (`grep -rnE '^func [A-Za-z0-9]*([Pp]tr|Ref)(\[T any\])?\([a-z]+ [^,)]*\) \*' --include='*_test.go' ...`). The module requires Go 1.27.5 (`go.mod:3`), and since Go 1.26 the built-in `new` accepts an expression: `new("x")` is a `*string`. `internal/api/contract_test.go:329` already uses `new("g1")`. Recommendation: no shared helper; each owning session replaces its copies with `new(...)` in its own files, keeping the type: `floatPtr(0)` (`internal/api/cves_test.go:220`) and `ptr(10)` (`internal/notify/slack_test.go:562`) become `new(0.0)` and `new(10.0)`, because `new(0)` is a `*int`. `internal/feed/ghsa/adapter_test.go:87,756` also define `strPtr` as a closure. Matches by package, definitions included: `grep -rcE '\b(strPtr|boolPtr|floatPtr|intPtr|ptr|ptrTo|toPtr)\(' --include='*_test.go' ...` gives api 19, check 75 (three files), feed/ghsa 12, feed/redhat 6, merge 14, notify 44, store 33.

### Same job, different names

**Org and user setup.** Besides `MustCreateOrg` (472 call sites), four helpers insert an organization by raw SQL or wrap `MustCreateOrg`:

Counts below are `grep -rhoE '\b<name>\(' --include='*_test.go' internal \| wc -l` minus the definition.

- `createTestOrg(t, *sql.DB)` (`internal/alert/evaluator_test.go:73`), raw `INSERT INTO organizations`, 61 calls in 15 `internal/alert` files.
- `seedOrg` (`internal/audit/writer_test.go:284`, 6 calls) and `seedAuditOrg` (`internal/store/audit_test.go:16`, 3 calls), the same raw `INSERT ... RETURNING id` under two names.
- `checkOrg` (`internal/store/check_test.go:40`), `MustCreateOrg` with a fixed name, 25 calls.

`CreateOrgMember` is called 126 times in `internal/api` tests and 118 in `internal/store` tests (`grep -rcE '\.CreateOrgMember\(' --include='*_test.go'`), often right after `MustCreateUser`, though not always (`internal/store/org_member_removal_test.go:118,129` removes a member and adds the same user back); how many are create-then-add pairs is not counted; `internal/store/scim_roles_test.go:50` wraps the pair as `mustCreateOrgMemberUser` (13 calls), and `internal/api/apikeys_test.go:670` (`addOrgMemberAndLogin`) adds login through HTTP. A `(*TestDB).MustCreateOrgMember(t, ctx, orgID, email, role) *generated.User` in `testutil` would serve both packages. The raw-SQL org inserts bypass `CreateOrg`; if a later migration adds a column that `CreateOrg` fills, they break in the same way raw CVE inserts do. Whether the raw inserts are deliberate (to avoid store code under test) is for the owning sessions to say.

**CSRF header on mutating requests.** `X-Requested-By` appears 161 times in `internal/api` tests and once in `cmd/cvert-ops` (`grep -rcE 'X-Requested-By' --include='*_test.go'`); of the api matches, nine are comments and one sets a deliberately wrong value (`internal/api/middleware_csrf_test.go`), leaving 151 places that set the header, 133 of them on a variable named `req`. `internal/api/auth_mfa_test.go:671` (`authedRequest`) is one of several request builders. This is an `internal/api` helper, not a `testutil` one: only `internal/api` builds requests to its own router. Owner: `api`.

**Delivery claim loops.** No duplicate found: `ClaimPendingDeliveries` is called directly in 3 test places (`internal/notify/dispatcher_test.go`, `internal/store/notification_delivery_test.go` twice) and the remaining delivery tests use `ClaimDeliveryWhenDue` or `ClaimUntilDeliveriesAttempted`.

**Fake HTTP servers.** `httptest.NewServer` (or `NewTLSServer`, `NewUnstartedServer`) by package: api 109, feed/generic 34, notify 33, feed/epss 14, feed/ghsa 11, feed/nvd 10, feed 10, feed/redhat 9, feed/osv 7, feed/mitre 7, feed/msrc 6, feed/kev 6, dev/cmd/capture-feeds 4, doctor 3, and one each in migrations, ingest, alert and cmd/cvert-ops (`grep -rcE 'httptest\.New(TLS|Unstarted)?Server\(' --include='*_test.go' ... \| awk` by directory). `internal/api` has 27 `new<Something>Server` constructors (`grep -rnE '^func new[A-Za-z]*Server\(' --include='*_test.go' internal/api \| wc -l`). They differ: some build `config.Config` plus `NewServer` plus `httptest.NewServer`, some return a `*Server` without a listener (`middleware_auth_test.go:54-64`), some are upstream fakes (`oauth_google_test.go:48`). Whether they share enough to consolidate is `api` work.

**Fake OIDC providers.** `testutil.NewMockOIDC` serves discovery, `/keys` and `/token`. `internal/api/oauth_google_test.go:48` (`newGoogleMockServer`) is a second copy of the same provider with `/jwks` instead of `/keys` and its own nonce mutex (`setNonce`, `getNonce`, lines 35 to 46). `internal/api/oauth_github_test.go:22` (`newGitHubMockServer`) is not OIDC (GitHub OAuth plus the user API) and is a separate job. The Google fake also issues `email_verified` (`oauth_google_test.go:85`), which `MockOIDC` does not. Proposal: give `MockOIDC` a configurable key-set path and extra claims, then `api` replaces `newGoogleMockServer`. Needs the `api` session to confirm nothing else in the Google fake differs.

**Mail sinks.** `NewTestSMTP` starts one Inbucket container per call. Five tests start one each in a full run: `internal/notify/email_test.go` (`TestEmailSend_BasicDelivery`, `TestEmailSend_SubjectHeaderInjection`, both serial) and three `internal/api` tests through `newEmailVerificationServerWithSMTP` (`auth_email_verification_test.go:217,329`, `disabled_account_test.go:258`). The Inbucket client helpers (`waitForMessages`, `listMessages`, `fetchMessage`, `internal/notify/email_test.go:123,138,153`) exist only in `internal/notify`; `internal/api` reads mail state another way. Proposal INFRA-6: one Inbucket container per test binary, started on first use and terminated by `Run` like the Postgres container, with a unique mailbox per test, and the Inbucket read helpers moved into `testutil`. Five starts would become two (one per binary), three fewer: at 1 to 2 s each (the notify tests' durations, which include their own work), 3 to 6 s summed before overlap.

**Golden servers.** `seedcorpus.go` has one `fetch<Feed>Golden` per feed (`seedcorpus.go:146-385`), each building an `httptest` handler with the feed's routing rule. Seven of the eight external golden tests (`internal/feed/<feed>/golden_test.go`, all `package <feed>_test`) build the same handler again (`fetchGolden` in nvd, mitre and redhat; inline in the others). The NVD copy also repeats the `t.Setenv("NVD_API_KEY", ...)` (`internal/feed/nvd/golden_test.go:214`), and the EPSS golden test runs a third NVD golden fetch of its own, with its own `t.Setenv` (`internal/feed/epss/golden_test.go:151-199`).

**Other duplicates across packages.**

- An EPSS fixture (CSV, gzip, `httptest` server, then the real `Apply`) is built twice: `internal/alert/watchlist_cve_test.go:130-149` and `internal/api/check_integration_test.go:198-222`. A `testutil` helper taking the scores and the score date would serve both (`testutil` already imports `internal/feed/epss`). INFRA-27.
- ZIP fixture builders with identical bodies: `internal/feed/mitre/adapter_test.go:1104-1128`, `internal/feed/osv/adapter_test.go:788-812`. Both are internal tests of packages `testutil` imports, so they stay.
- Default slog logger replaced by hand, outside `CaptureDefaultLog`: `internal/ingest/handler_test.go:378-379`, `internal/feed/generic/adapter_test.go:161-162,826-827`. That is the process-wide state `dev/testing-pitfalls.md` section 16 warns about; the owning sessions should check whether these tests are parallel and whether they restore the standard `log` package. INFRA-28.
- `SeedCorpus` keeps its eight golden servers open until the calling test ends (`t.Cleanup` at `seedcorpus.go:178,208,229,255,276,333,378,400`), though each is used only during its feed's fetch. Closing each after its fetch frees them sooner; no measured time saving, so recorded and folded into the corpus-template unit, which rewrites these functions anyway. Exporting one constructor per feed from `testutil` (for example `testutil.GoldenFeedClient(t, "nvd") *http.Client`, the rewriting client pointed at a server with that feed's routing) would remove about 25 to 45 lines from each golden test. Risk: the golden tests are the drift guard for each adapter, and sharing their server with `SeedCorpus` couples the two. Recommendation: low priority; propose to `store-data` and let that session decide (INFRA-13).

## 4. Import cycles: what cannot move into `internal/testutil`

`internal/testutil` imports (`go list -f '{{join .Imports "\n"}}' ./internal/testutil | grep cvert-ops`):

```
internal/feed, internal/feed/{epss,ghsa,kev,mitre,msrc,nvd,osv,redhat}, internal/log, internal/merge, internal/store, internal/store/generated, migrations
```

plus everything those import. A package P on that list, or imported by one of them, cannot use `testutil` from an internal (`package P`) test, because the test binary would import P through `testutil` and the compiler rejects it as an import cycle. External tests (`package P_test`) can, which is why `internal/feed/epss` and `internal/merge` keep their `TestMain` in the external package (`dev/implementation-log/2026-11-03T0747Z-test-infrastructure-one-postgres-container-per-test-binary.md`, "Gotchas").

Consequences for the consolidation list:

| Helper | Why it cannot move, or where it can |
|---|---|
| `cveIDs`, `decodeCursor`, `newTestAdapter`, `newArchiveServer`, `captureWarnings` in `internal/feed/mitre` | internal tests of `mitre`: `testutil` imports `internal/feed/mitre` (`seedcorpus.go:23`) |
| `newArchiveServer` in `internal/feed` | internal test of `feed`: `testutil` imports `internal/feed` (`seedcorpus.go:19`) |
| `newTestAdapter`, pointer helpers in `internal/feed/redhat`, `internal/feed/osv` | internal tests of adapters `testutil` imports (`seedcorpus.go:26,27`) |
| `mustCreateNotificationChannel` (notify version) | it calls `notify.CreateChannel`; `testutil` importing `internal/notify` would make every `notify` internal test a cycle |
| Anything that needs `internal/api`, `internal/alert` or `internal/notify` types | same reason; those helpers stay in their packages |
| `countPendingDeliveries`, `mustCreateAlertRule`, `readSentinel`, `setOrgSuspended`, `MustCreateOrgMember` | can move: they need only `internal/store` and `internal/store/generated`, which `testutil` already imports (`postgres.go:29`). `notify`, `cmd/cvert-ops` and `api` are not imported by `testutil`; `store` is, but its callers are external `store_test` files (for example `internal/store/alert_rule_test.go:3`), which may import `testutil` |

A note on `internal/store` itself: 52 of its 53 test files are the external package `store_test`, and the one internal file, `export_test.go`, does not import `testutil` (`grep -m1 -h '^package' internal/store/*_test.go \| sort \| uniq -c`; `grep -l '^package store$' internal/store/*_test.go \| xargs grep -l testutil` prints nothing). The same holds for every package `testutil` imports: a helper that needs a package's unexported identifiers stays in that package's `export_test.go` or internal tests.

## 5. `dev/prototypes/dbsc`

`dev/prototypes/dbsc` has its own `go.mod` (`module github.com/scarson/cvert-ops/dev/prototypes/dbsc`), so `go test ./...` from the repository root does not include it: `go list ./... \| grep -c prototypes` prints 0. Out of scope; left alone.

## 6. Findings

Costs are wall-clock per default run from the orchestrator's baseline logs where they exist (2026-12-14, one package at a time, no `-race`), and from CI run 48423949942 where stated. "Pending" means the baseline log for that package did not exist yet.

| ID | Category | Cost | Evidence | Proposed fix | Files touched | Risk |
|---|---|---|---|---|---|---|
| INFRA-1 | performance | 369.4 s observed serial budget of the 19 seeding tests: alert 190 of 349 s, api 79 of 138 s, store 48.5 of 76 s, merge 33 of 38 s, testutil 19 of 46 s | 19 serial `SeedCorpus` calls; a quiet seed is about 13.7 s; detail in `inventory-seedcorpus.md` | corpus template database per test binary (`inventory-seedcorpus.md`, recommendation) | `internal/testutil/seedcorpus.go`, `postgres.go`, new tests | medium: must reproduce today's corpus exactly; equivalence test specified |
| INFRA-2 | performance | makes 19 `SeedCorpus` calls and 11 NVD `GoldenPatch` call sites serial; each serial caller blocks every parallel test of its binary while it runs | `t.Setenv("NVD_API_KEY", ...)` at `seedcorpus.go:184`; the NVD golden fetch makes one request (`internal/feed/nvd/adapter.go:261-288`), so the faster limiter it selects is never used; NVD call sites in `inventory-seedcorpus.md` section 2 | drop the `t.Setenv` from `fetchNVDGolden` | `internal/testutil/seedcorpus.go` | low: the key changes only the limiter and a request header the fixture server ignores |
| INFRA-3 | performance | measured: container startup 4.1 to 9.3 s plus migration 1.1 to 2.2 s per DB-backed binary (16) | `inventory-db-lifecycle.md` section 4, results | none: the startup is Docker's, and caching the migration would save 1 to 2 s at the risk of a stale schema | — | — |
| INFRA-4 | performance | per `NewTestDB` call: clone 0.05 to 0.53 s, pools negligible, first connections 0.01 to 0.07 s, drop 0.03 to 0.14 s; 1,797 static call sites | `inventory-db-lifecycle.md` section 4, results | INFRA-29 for the clone, INFRA-25 for the handles | `internal/testutil/postgres.go` | low |
| INFRA-5 | helper | 4 duplicated helpers, 9 copies (2 + 2 + 2 + 3) | section 3 table | add `CountPendingDeliveries`, `MustCreateAlertRule`, `ReadEncryptionSentinel`, `SetOrgSuspended` to `TestDB`; owners adopt | `internal/testutil/` new file plus tests | low |
| INFRA-6 | performance, helper | one Inbucket container start per caller, 5 per run; sharing saves 3 starts, about 3 to 6 s summed (`TestEmailSend_BasicDelivery` 1.99 s, `TestEmailSend_SubjectHeaderInjection` 1.08 s in the notify baseline, own work included) | `smtp.go:27`; callers listed in section 3 | per-binary Inbucket started on first use, terminated by `Run`, unique mailbox per test; move the Inbucket read helpers from `internal/notify/email_test.go` | `internal/testutil/smtp.go`, `postgres.go` (`Run`) | medium: `Run` must terminate a second container; owner-sweep rules apply |
| INFRA-7 | inconsistency | one copy bypasses the production path | `internal/notify/org_suspension_test.go:23` raw `UPDATE organizations` against `AdminPatchOrg` in the other two | covered by INFRA-5 (`SetOrgSuspended` through `AdminPatchOrg`); `notify` adopts | — | low |
| INFRA-8 | helper | 244 `CreateOrgMember` calls (api 126, store 118), many after `MustCreateUser`; pairs not counted | section 3 | `(*TestDB).MustCreateOrgMember(t, ctx, orgID, email, role)` | `internal/testutil/must.go` | low |
| INFRA-9 | inconsistency | 175 raw-SQL CVE insert calls (125 `SeedTestCVE`, 50 alert `insertCVE`) against a documented rule | `seed.go:31`, `internal/alert/evaluator_test.go:87,214` | Sam decides: amend the rule to allow `SeedTestCVE` for tests that need a minimal row without child tables, or plan a migration of callers to hand-built patches through `merge.Ingest` | `CLAUDE.md` or many test files | low to decide; high to migrate |
| INFRA-10 | helper | 13 top-level pointer helpers in 6 packages, plus closures | section 3 | none in `testutil`: owners use `new(expr)` (Go 1.26+) | owners' files | none |
| INFRA-11 | inconsistency | a second OIDC provider fake (about 60 lines) | `internal/api/oauth_google_test.go:35-113` against `mock_oidc.go` | extend `MockOIDC` (key-set path, extra claims) if the Google test needs nothing else; `api` adopts | `internal/testutil/mock_oidc.go` | low |
| INFRA-12 | performance | 19.5 s of `internal/testutil`'s 46.2 s: two serial container tests without a recorded reason pause the package's parallel tests | `ryuk_test.go:26` (17.85 s), `owner_test.go:128` (1.60 s) | make both parallel after checking that no assertion depends on another test's containers | `internal/testutil/ryuk_test.go`, `owner_test.go` | low |
| INFRA-13 | duplicate | about 25 to 45 lines in each of seven golden tests | section 3, golden servers | optional per-feed golden client in `testutil`, adopted by `store-data` if it wants it | `internal/testutil/seedcorpus.go` (split), feed golden tests | medium: couples the drift guards to the corpus helper |
| INFRA-14 | unused | `NewGoldenServer` has no caller outside its own tests | `goldenserver.go:16` | report only | — | — |
| INFRA-25 | resource leak | two `*sql.DB` handles and their goroutines left open per `NewTestDB` call | `inventory-db-lifecycle.md` section 5 | close both in `NewTestDB`'s cleanup | `internal/testutil/postgres.go`, `postgres_test.go` | low |
| INFRA-26 | cannot-fail | a transient Docker error during inspection counts as "container removed", so the Ryuk and orphan-sweep tests can pass without the removal | `ryuk_test.go:70-76,84-89`, `owner_test.go:86-95` | treat only a classified not-found error as absence; fail or retry on any other error | `internal/testutil/ryuk_test.go`, `owner_test.go` | low; strengthens the tests |
| INFRA-27 | helper | one EPSS fixture builder written twice (about 20 lines each) | `internal/alert/watchlist_cve_test.go:130-149`, `internal/api/check_integration_test.go:198-222` | `testutil` helper that applies given EPSS scores for a given date through the real `Apply` | new file in `internal/testutil` | low |
| INFRA-28 | inconsistency | default slog logger replaced outside `CaptureDefaultLog` in two packages | `internal/ingest/handler_test.go:378-379`, `internal/feed/generic/adapter_test.go:161-162,826-827` | owners adopt `CaptureDefaultLog` or show the tests are serial and restore the `log` package | owners' files (`alert-notify`, `store-data`) | low |

## 7. Helper requests from other areas

The `internal/api` inventory (`inventory-internal-api.md` section 7, "Helper requests for the `infra` session", and findings API-1, API-6, API-7, API-9, API-17, API-18) and the `alert-notify` inventories (`inventory-internal-alert.md` sections 2 and 7, `inventory-alert-notify-small.md` rows H1 to H3) asked for overlapping helpers. The two inventories number them differently, so they are named here by what they do.

| Request | From | Verdict | Proposed API | Build cost |
|---|---|---|---|---|
| **Corpus template and a per-test clone, no `t.Setenv`** | api (4 serial callers, 79 s of a 101 s serial phase, all in CI shard A-I); alert (4 callers keep the corpus, 5 move to targeted merges) | agree; the design is `inventory-seedcorpus.md` section 6 | `testutil.NewCorpusDB(t) *TestDB`: the same `TestDB` as `NewTestDB`, cloned from a corpus template that holds the seed's data and nothing else. A fixture that today calls `NewTestDB` itself takes the database as an argument instead (for example `newSecurityFixture` split into a constructor over a given `*TestDB`), so `testutil` needs no option for it | about 200 to 300 lines with tests: the seed made error-returning, a cluster-owned corpus database, sealing, the equivalence, first-use, failure and sealing tests |
| **`SeedCorpus` and `GoldenPatch` without `t.Setenv("NVD_API_KEY")`** | api, alert (11 alert tests and 7 api tests serial for this reason: the four api corpus callers plus three direct NVD golden callers, `internal/api/cves_test.go:1068,1106,1131`) | agree; first unit | no API change: the `t.Setenv` is deleted. The key needs neither passing nor setting, because the golden fetch makes one request and never waits on the limiter. Without it the adapter reads any key in the developer's environment and sends it as a header to the local fixture server (`internal/feed/nvd/adapter.go:82-95,192-195`); the fixture transport can strip that header if full independence from the environment is wanted | a one-line deletion plus a parallel-caller test and the stricter `TestSeedCorpus` |
| **Golden patches built once per feed per binary** | api (6 call sites) | not now | — | caching means every caller shares one `[]feed.CanonicalPatch` with slices and pointers inside, and some callers change the patch they get (`inventory-seedcorpus.md` section 5). Measured fetch costs per call are small (NVD 0.02 to 0.20 s, KEV 0.01 s, OSV 0.2 to 1.2 s, MITRE 0.02 s quiet and 2.4 s under load: `inventory-db-lifecycle.md` section 4). Revisit if a package shows them adding up |
| **Rate limiters injectable or unlimited for the golden servers** | alert | possible only with a production change | an adapter option, for example `msrc.New(client, msrc.WithRateLimiter(l))`, in MSRC and Red Hat (the only adapters that wait on the fixtures); production defaults unchanged. Both keep the limiter in an unexported field (`internal/feed/msrc/adapter.go:56-67`, `internal/feed/redhat/adapter.go:58-69`), which their own tests replace directly (`internal/feed/msrc/adapter_test.go:577`, `internal/feed/redhat/adapter_test.go:1244`); that is out of `testutil`'s reach, and a test-only export would not be either | small, but it changes production code, so it is a separate PR under TDD with the orchestrator's decision. With the corpus template it saves 5.5 s per actual seed: one template preparation per binary that uses it, the remaining direct seeds (merge 2, testutil 1, api up to 3, now parallel) and new equivalence tests. Not proposed now |
| **One SMTP sink per binary with per-test mailboxes** | api (3 Inbucket starts in tests of 11.3, 9.4 and 6.8 s; 14 password-reset tests whose fixtures send to the host's port 1025, 15 failed delivery attempts in the baseline, real mail into a developer's Mailpit if one is running); notify (2 starts) | agree, and higher priority than section 6's INFRA-6 gave it: the port-1025 tests are a hygiene defect, not only a cost | `testutil.SharedSMTP(t) *TestSMTP`: one Inbucket container per binary, started on first use with the owner labels by an error-returning start outside any test's cleanup, terminated at once if it fails partway, and terminated by `Run`, also in a binary that never started Postgres (`postgres.go:82-88` terminates only the Postgres container today). `(*TestSMTP).NewMailbox(t) Mailbox` returns an address and its Inbucket mailbox name together. Inbucket names a mailbox by the address's local part (its default naming), lower-cased, so the local part is random per call (64 bits), also across repeated runs of a test; two addresses differing only in domain share one mailbox, which is why the local part, not the domain, carries the randomness (confirmed by `TestMailbox_NamedByLocalPart` in the shared SMTP sink unit). Readers: `ListMessages(t, mb)` (no waiting, for checks that a mailbox stays empty, as the header-injection test does, `internal/notify/email_test.go:102-105`), `WaitForMessages(t, mb, n)` and `Message(t, mb, id)`, moved from `internal/notify/email_test.go:123-153`. Registration and resend send the same message with the same subject (`internal/api/auth.go:203-205`, `auth_email_verification.go:132,142-183`), so a resend test waits for the registration mail, records its message ID, then requires a new ID after the resend. Forgot-password sends asynchronously (`auth_password_reset.go:139-166`), so those tests wait | about 200 lines with tests; `Run` gains a second container to terminate. `NewTestSMTP` stays until its callers have moved |
| **`MockOIDC` options for Google** | api (`newGoogleMockServer`: 11 calls in `oauth_google_test.go`, 1 in `provider_sign_in_test.go:74`; 36 constructions at run time, because six provider-matrix tests build every provider, `provider_sign_in_test.go:46-53,345-525`, and each generates a 2048-bit RSA key) | agree | `NewMockOIDC(t, opts ...MockOIDCOption)` with `WithKeySetPath(path)`, `WithAuthorizationPath(path)` (Google's fake serves `/auth`, the generic one `/authorize`), `WithKeyID(id)`, `WithSubject`, `WithEmail`, `WithAudience`, `WithClaims(map[string]any)` (Google's `email_verified`; `name` if wanted) and `WithTokenResponse(map[string]any)` (`scope` if wanted), plus a small `NewMockGoogle(t)` that sets the values the Google tests depend on (`oauth_google_test.go:59-103,306-314`). Keys stay independent per mock by default, as today; `WithSharedKey()` reuses one key generated once per binary for callers that opt in after profiling shows the key generation matters. The 14 existing `NewMockOIDC` calls keep working unchanged | about 100 lines with tests, including a test that two default mocks have different keys and that option maps are copied. The default stays independent because a shared default would weaken any future test that tells providers apart; no current test builds two mocks whose distinct keys matter (the cross-org test uses one mock for two connections, `oauth_oidc_test.go:332-337`) |
| **Merge-backed bulk CVE builder** | alert (`bulkInsertCVEs`, `ingestScoredCVEs` at `internal/alert/dryrun_lookback_test.go:261`, 4 tests); notify (the 501-row `SeedTestCVE` loop, `internal/notify/worker_test.go:1524-1552`) | agree Three operations, each with its own job. `(*TestDB).IngestCVEs(t, ctx, source string, specs []CVESpec)` with `CVESpec{ID string; Status string; Description string; Severity string; CVSSv3 *float64; Published *time.Time}`: specs are validated first (canonical `CVE-YYYY-N` IDs, no duplicates), then each is one `merge.Ingest` call, eight workers with errors reported from the test goroutine as in `ingestScoredCVEs`. `(*TestDB).ApplyEPSSScores(t, ctx, scoreDate time.Time, scores map[string]float64)`: writes a CSV and runs the real EPSS `Apply`, then checks that every score was stored, because `Apply` skips rows whose ID is not a canonical CVE ID with only a warning (`internal/feed/util.go:175-180`, `internal/feed/epss/adapter.go:256-261`); it serves the duplicated EPSS fixtures (INFRA-27), which score existing golden rows (`internal/api/check_integration_test.go:198-222,248`) or re-score one (`internal/alert/watchlist_cve_test.go:347-348,382`). `(*TestDB).SetModifiedCanonical(t, ctx, ids, at)`: moves `date_modified_canonical` only, for the digest test (`internal/notify/worker_test.go:1524-1552`); `ageCorpus`, which moves three columns the evaluator scans separately (`internal/alert/watchlist_cve_test.go:155-160`, `internal/alert/evaluator.go:974-977`), stays where it is. Migration note: `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap` uses IDs such as `CVE-EPSSCAP-000001` (`internal/alert/evaluator_test.go:340-359,1410-1415`), which the EPSS path would drop silently; it needs numeric IDs when it moves | about 200 lines with tests, including a malformed-ID test. It replaces `SeedTestCVE` only where a test needs none of what `SeedCVEOpts` can set and the builder cannot (KEV fields, exploit availability, an explicit `material_hash`, `seed.go:14-25`); identical inputs through merge also give identical hashes, where `bulkInsertCVEs` made unique ones (`internal/merge/hash.go:27-38`) |

Not requests, but answered here:

- **`TestSmokeHealthz` starts a Postgres container without owner labels** (`internal/api/smoke_test.go:33-39`, API-6). The owner sweep never removes a container without both labels (`docs/testing/testcontainers-leftover-containers.md`, "Fails safe"), so when Ryuk is disabled or cannot start (CI, and this host before the 2026-11-09 socket fix), a run killed by its timeout leaves that container until someone removes it by hand. The `api` session's fix, moving it to `NewTestDB`, is right.
- **`automemlimit`'s ERROR line in `cmd/cvert-ops` tests** (AN-41). Its `init` runs before `TestMain`, so `testutil` cannot silence it from inside the binary. It belongs nowhere in `ci.yml`: CI runs on Linux, where the line does not appear, and `AUTOMEMLIMIT=off` there would only change what the tests run under. The fix is the production change AN-41 proposes (import the package only on Linux), already decided and assigned (`DECISIONS.md`).

## 8. Proposed fix units in this file's scope

Each unit changes `internal/testutil` and adopts its change there only; the package sessions adopt it in their own files after the unit is on `origin/dev`. Most units only add code; unit 1 deletes a line, and unit 2 changes `SeedCorpus`'s internals.

In order. Units 1 and 2 gate about 160 s of serial time in `internal/alert` and `internal/api`, more than any other change in the campaign, so they go first.

1. **SeedCorpus and GoldenPatch without `t.Setenv`** (INFRA-2, and INFRA-15: `TestSeedCorpus` requires all eight feeds and pins stored CVEs, per-source counts and EPSS coverage). One-line deletion in `seedcorpus.go`, a parallel-caller test, the stricter `TestSeedCorpus`. Unblocks parallel callers at once.
2. **Corpus template** (INFRA-1, INFRA-17). `NewCorpusDB(t) *TestDB`, the error-returning seed, the equivalence, first-use, failure and sealing tests, the `dev/testing-pitfalls.md` section 9 correction. Detail in `inventory-seedcorpus.md`. After unit 1, which touches the same file. Unit 2 closes its own seeding pool and `*sql.DB` itself, whether or not unit 4 has landed.
3. **Shared SMTP sink** (INFRA-6, upgraded by the api requests). `SharedSMTP`, `NewMailbox`, the moved Inbucket readers.
4. **`NewTestDB` closes its `*sql.DB` handles** (INFRA-25). `postgres.go` and `postgres_test.go`.
5. **`FILE_COPY` clones** (INFRA-29): measured on 2026-12-14 and not adopted (about 14.5% faster in `internal/store`, no change in `internal/api`; `inventory-db-lifecycle.md` section 4, "Whole-package `STRATEGY FILE_COPY` experiment").
6. **Merge-backed bulk CVE builder, EPSS scores and canonical-time setter** (the bulk builder request in section 7, INFRA-27).
7. **Store-level helpers on `TestDB`** (INFRA-5, INFRA-7, INFRA-8). `CountPendingDeliveries`, `MustCreateAlertRule`, `ReadEncryptionSentinel`, `SetOrgSuspended`, `MustCreateOrgMember` in a new file, each with its own test and break test.
8. **MockOIDC options** (INFRA-11 and the api request).
9. **testutil's own container tests** (INFRA-26 first, then INFRA-12): classified not-found checks, then parallel where the dead-owner container cannot be swept early.

Units 2, 3 and 6 each add their own files (a new corpus file with changes to `seedcorpus.go`; `smtp.go`; a new builder file), but units 2 and 3 also both change the cluster's lifecycle in `postgres.go` (a second database, a second container), and units 4 and 5 both touch `postgres.go`; those four land one after another.
