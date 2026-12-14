# Inventory and findings: `internal/api`

Area `api` of the test-suite audit of 2026-12-14. Campaign rules: `CAMPAIGN.md` in this directory. Inventory template: `README.md` in this directory, section "Inventory template". Audited commit: `origin/dev` at `36c52358`.

Sources: static analysis of `internal/api/*_test.go`, and the orchestrator's baseline log `baseline/internal-api.jsonl`. That log is one `go test -json -count=1` run of this package alone, without `-race`, on 2026-12-14 from 00:49:35 CST. The orchestrator's run of `internal/alert/dsl` started at 00:49:31 and overlapped it, so the first minute is not a quiet-host measurement. No test was run for this inventory. The findings in section 4 were found by this session's Astra collaborator (Codex session `cvert-testaudit-api`, turn 1) and checked by this session (section 4 says which ones). Astra reviewed the whole draft once (turn 2). Its corrections to the timing model, the cost estimates and the fix-unit sequencing are applied here, and some sums in section 2 come from its read-only Python commands over the log (`C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-api/turn-002.reply.md`, commands A to D).

Conventions in this file:

- Commands run from `internal/api/` unless they start with a path.
- `$B` is `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/baseline`.
- `$R` is the output directory of `test-timing-report --out $R $B/internal-api.jsonl`. `test-timing-report` is the toolsmith tool at `C:/Users/Sam/.local/share/toolsmith/tools/bin/test-timing-report`. It reads a `go test -json` stream and writes `tests.tsv`, `classes.tsv` and `summary.md`.
- "Serial" means a top-level test that does not call `t.Parallel()`. Go runs every serial top-level test before it releases any parallel one, so the summed time of the serial tests is added in full to the package's wall-clock.

## 1. Shape

| What | Count | Command |
|---|---|---|
| Test files | 106 (105 with tests, plus `request_cookie_test.go`, which has helpers only) | `ls *_test.go \| wc -l` |
| Top-level tests | 1,199 | `awk '/^ok /{ if ($2 ~ /internal\/api$/) print n; n=0; next} /^Test/{n++}' $B/go-test-list.txt` |
| `func Test` declarations | 1,200 (the 1,199 above and `TestMain`) | `grep -cE '^func Test' *_test.go \| awk -F: '{t+=$2} END{print t}'` |
| Test cases, subtests included | 2,047: 1,860 leaf tests, 187 parents; 2,046 passed, 1 skipped (`TestCheckIntegration_TargetedPatches/Mixed_snapshot`) | `test-timing-report` on `$B/internal-api.jsonl` |
| Package-local helper functions (`func` not named `Test...`) | 358 | `grep -nE '^func [a-z][A-Za-z0-9_]*\(' *_test.go \| wc -l` |
| `NewTestDB(` call sites | 800 | `grep -E 'NewTestDB\(' *_test.go \| wc -l` |
| `SeedCorpus(` call sites | 4 | same, with `SeedCorpus\(` |
| `GoldenPatch(` / `GoldenAdvisory(` call sites | 6 (`cves_test.go` 3, `check_integration_test.go` 3) | `grep -c 'GoldenPatch(\|GoldenAdvisory(' *_test.go` |
| `SeedTestCVE(` call sites (raw-SQL CVE rows) | 32 | `grep -E 'SeedTestCVE\(' *_test.go \| wc -l` |
| `t.Parallel()` calls | 1,202 (top-level and subtests) | `grep -E 't\.Parallel\(\)' *_test.go \| wc -l` |
| Serial top-level tests | 91, in the baseline log and by the static check (the static check counts only `t.Parallel()` at one tab of indentation) | log: the command under section 2, "Serial tests"; static: `awk 'FNR==1{if(name!="" && !par) print fn" "name; name=""} /^func Test/{if(name!="" && !par) print fn" "name; name=$2; sub(/\(.*/,"",name); par=0; fn=FILENAME} /^\tt\.Parallel\(\)/{par=1} END{if(name!="" && !par) print fn" "name}' *_test.go \| grep -v TestMain` |
| `testutil.CaptureDefaultLog` users (serial by design) | 15 tests | `grep -nE 'CaptureDefaultLog\(' *_test.go` |
| `t.Setenv` in this package | 0 direct. `testutil.SeedCorpus` and `testutil.GoldenPatch(t, "nvd", ...)` call `t.Setenv("NVD_API_KEY", ...)` (`internal/testutil/seedcorpus.go:184`), which makes every caller serial | `grep -n Setenv ../testutil/seedcorpus.go` |
| `time.Sleep` | 3: `auth_lockout_test.go:75` (3 s, lockout expiry), `deliveries_test.go:891` (100 ms poll), `admin_security_events_test.go:192` (5 ms between inserts) | `grep -nE 'time\.Sleep\(' *_test.go` |
| Extra containers | 4 per package run: 3 Inbucket SMTP containers through `newEmailVerificationServerWithSMTP` (`auth_email_verification_test.go:46`, used at `:217`, `:329`, `disabled_account_test.go:258`), and a second Postgres container in `TestSmokeHealthz` (`smoke_test.go:33`) | `grep -n 'newEmailVerificationServerWithSMTP(\|tcpostgres.Run' *_test.go` |
| `httptest.NewServer` | 109: 73 wrap a `Handler()` of the server under test; 23 wrap middleware probes (`handler`, `r`); 13 are fakes of an upstream or a webhook receiver | `grep -E 'httptest\.NewServer\([a-zA-Z.]*Handler\(\)\)' *_test.go \| wc -l`, then the remaining lines grouped by argument |
| `NewServer(` call sites | 178: 112 inline in 90 tests, the rest in about 40 builder helpers | `awk 'FNR==1{flush()} function flush(){ if(name!="" && n>0) {if (name ~ /^Test/) {t++; s+=n} else h++} name=""; n=0 } /^func /{flush(); name=$0; sub(/^func (\([^)]*\) )?/,"",name); sub(/\(.*/,"",name)} /NewServer\(/ && !/^\s*\/\//{n++} END{flush(); print t, s, h}' *_test.go` |
| `X-Requested-By` literal | 161: 75 in 74 per-endpoint request helpers, 85 inline in 72 tests | `awk` over `*_test.go` that attributes each `X-Requested-By` line to its enclosing `func` (same shape as the `NewServer` command) |
| `doRegister(` / `doLogin(` call sites | 645 in 43 files / 569 in 41 files | `grep -E 'doRegister\(' *_test.go \| wc -l`, `grep -lE ... \| wc -l` |
| `auth.IssueAccessToken` call sites (signed token without the login flow) | 67 in 18 files | `grep -E 'IssueAccessToken' *_test.go \| wc -l` |

### Files by size

The ten largest test files hold 426 of the 1,199 top-level tests (`for f in *_test.go; do echo "$f $(grep -cE '^func Test' $f) $(wc -l <$f)"; done \| sort -k3 -nr`):

| File | Tests | Lines | `NewTestDB` |
|---|---|---|---|
| `auth_mfa_test.go` | 81 | 3,942 | 80 |
| `auth_test.go` | 54 | 2,615 | 54 |
| `alert_rules_test.go` | 49 | 2,496 | 49 |
| `channels_test.go` | 45 | 2,144 | 39 |
| `orgs_test.go` | 51 | 2,058 | 51 |
| `cves_test.go` | 33 | 1,678 | 19 |
| `sso_test.go` | 34 | 1,500 | 28 |
| `watchlists_test.go` | 29 | 1,458 | 29 |
| `saved_searches_test.go` | 24 | 1,413 | 24 |
| `scim_admin_test.go` | 21 | 1,265 | 2 |

The package is split by feature, one test file per handler file, which matches the production files. The size problem is the one test binary: every targeted run compiles all 106 files. A targeted run pays nothing else it does not need: `TestMain` (`main_test.go:12`) only calls `testutil.Run`, the shared container starts at the first `NewTestDB` call, so a DB-free targeted run starts no container, and the package's only `init` (`openapi_spec.go:45`) sets three huma variables.

## 2. Time

From the baseline log (`test-timing-report --out $R --top 40 $B/internal-api.jsonl`):

| What | Value |
|---|---|
| Package elapsed (package `pass` event) | 138.7 s |
| Run window, first test start to last test end | 137.6 s |
| Summed test time | 986.1 s (summed/window 7.2) |
| Serial phase: first test start (00:49:35.73) to the first `cont` event of a top-level test (00:51:17.04) | **101.3 s, 73% of the package's wall-clock** |
| Parallel phase | 36.2 s (top-level release to the last test's end at 00:51:53.28), about 1,108 tests, 21-23 in flight in every 5 s bucket (`$R/timeline.tsv`) |
| Time before the first test starts | 0.2 s (package `start` to first `run`) |
| First database-backed test | `TestNLSearchHandler_InvalidCursor`, 5.35 s, of which its subtests take 0.06 s. The rest includes the shared container start and template migration and the test's own setup; the log does not separate them. |

The whole-run mean of 6.05 tests in flight (`test-timing-report`) does not mean the package is well parallelised. It averages a 101.3 s serial phase, with zero to two tests in flight (the 5 s buckets of `$R/timeline.tsv` before 100 s never average more than 2.00), and a 36.2 s parallel phase at 21-23. The serial phase is the larger cost.

The first top-level `cont` event: `grep '"Action":"cont"' $B/internal-api.jsonl \| grep -v '"Test":"[^"]*/' \| head -1`. Earlier `cont` events, from 00:51:04, belong to the parallel subtests of the serial `TestDryRun_StatementTimeoutAnswersTimeLimit`.

**The parallel phase stays at about 24 occupied slots.** `go test` runs at most `-parallel` tests at once, which defaults to `GOMAXPROCS` (24 logical CPUs on this host by `nproc`; the test binary's actual setting is not in the log). Counting each paused subtest under its top-level test, the parallel phase holds about 864.8 summed test-seconds, which over 36.2 s is 23.9 tests running per second of wall-clock. Aggregate parallel work therefore explains the phase's length. The log does not show which resource sets the elapsed time of each occupied slot (CPU, PostgreSQL, HTTP), so the effect of a different `-parallel` needs a controlled measurement. Two consequences that hold either way:

- A second saved in a parallel test shortens the phase by about 1/24 s here. In CI the divisor is smaller: the repository is public (`gh repo view --json visibility`), so `ubuntu-latest` runners have 4 vCPUs and `-parallel` defaults to 4. Per-test savings weigh more there, by a factor this log cannot give.
- A test that waits for a container (`TestSmokeHealthz`, the three Inbucket tests) holds one of the slots while it waits.

The nested-attribution sums in this section come from Astra's read-only Python over the log (turn 2 reply, command A, at `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-api/turn-002.reply.md`).

### Serial tests

91 serial top-level tests, 101.2 s summed. Command (the second `grep` drops the package's own `pass` event, which has no `Test`): `grep -E '"Action":"(pause\|pass\|fail\|skip)"' $B/internal-api.jsonl \| grep '"Test":' \| grep -v '"Test":"[^"]*/' \| sed -E 's/.*"Action":"([a-z]+)".*"Test":"([^"]*)"(.*"Elapsed":([0-9.]+))?.*/\1 \2 \4/' \| awk '$1=="pause"{p[$2]=1; next} {e[$2]=$3} END{for(t in e) if(!p[t]) print e[t], t}' \| sort -rn`.

| Serial tests | Summed elapsed | Why serial |
|---|---|---|
| `TestCVEs_KEVFieldsOnSeededCorpus` 33.92 s, `TestGetCVEFixStatus_SeededCorpus` 15.88 s, `TestCheckIntegration_GoldenCorpusNoCursors` 15.62 s, `TestCheckIntegration_GoldenCorpus` 13.75 s | **79.2 s** | `SeedCorpus` calls `t.Setenv("NVD_API_KEY")` (`cves_test.go:1495`, `cves_fix_status_test.go:50`, `check_integration_test.go:236-239` say so). Nearly all of each test's time passes before its first subtest starts: 33.83, 15.77, 15.53 and 13.42 s. That time is `SeedCorpus` and the test's other fixture work. The 33.9 s run is the outlier: 13.7 s passed between its GHSA and OSV progress lines, against 3.3 s in the first corpus test. No other baseline package was running then (`internal-alert-dsl.jsonl` ends at 00:49:33, before this package starts), and the log does not show the cause. |
| `TestDryRun_StatementTimeoutAnswersTimeLimit` | 10.22 s | `CaptureDefaultLog` (`dry_run_failure_test.go:101-102`); it waits for the real 10-second dry-run statement timeout, `dryRunStatementTimeoutMS` (`internal/alert/dryrun_tx.go:20`), which the API tests cannot change |
| `TestNLSearchHandler_InvalidCursor` | 5.35 s | reads the process-wide `AIRequestsTotal` counter (`ai_test.go:1091-1095`); justified. As the first database test it carries the shared container start, which some test pays wherever it runs |
| `TestGetCVE_ReturnsCPEMatchRanges`, `_ReturnsCNAAffectedBeforeNVDAnalysis`, `_CPEMatchesSkipNotVulnerablePlatform` | 2.33 s | `GoldenPatch(t, "nvd", ...)` (`cves_test.go:1040,1078,1103`) calls `t.Setenv`; no comment says so |
| `TestGetCVE_ReturnsEveryRangeAndVersionField` | 0.52 s | none: it builds its patch by hand (`cves_test.go:1129-1163`) and uses no golden fixture |
| The ten `TestAdminFeeds_*` in `feeds_test.go` | 1.70 s | none stated. Two (`_RegisteredGenericFeedVisible`, `_TriggerRegisteredGenericFeed`) register a feed in the process-wide registry and reset it in cleanup (`feeds_test.go:285-286,332-333`). The list tests compare the response with `ingest.AllFeedNames()`, and the trigger handlers read the registry through `IsKnownFeed` and `QueueForFeed` (`internal/ingest/feeds.go`). So most of these read global state; which ones can run in parallel needs that lifecycle checked case by case. |
| 14 other `CaptureDefaultLog` tests | 1.35 s | the default logger (justified by `dev/testing-pitfalls.md` §16) |
| 57 other tests, mostly DB-free (`contract_test.go` 33, `openapi_test.go` 13) | 0.58 s | no `t.Parallel()`; costs nothing measurable |

By CI shard, the serial time is almost all in `^Test[A-I]`: 45 serial tests, 94.79 s, against 46 serial tests, 6.43 s, in `^Test[J-Z]` (same command, split with `awk '$2 ~ /^Test[A-I]/'`).

### Slowest 20 top-level tests

Elapsed as Go reports it (excludes time paused waiting for `t.Parallel`), from `$R/classes.tsv`:

| Elapsed s | Test | File | Serial | Where the time goes |
|---|---|---|---|---|
| 33.92 | `TestCVEs_KEVFieldsOnSeededCorpus` | `cves_test.go:1494` | yes | `SeedCorpus` |
| 15.88 | `TestGetCVEFixStatus_SeededCorpus` | `cves_fix_status_test.go:49` | yes | `SeedCorpus` |
| 15.62 | `TestCheckIntegration_GoldenCorpusNoCursors` | `check_integration_test.go:488` | yes | `SeedCorpus` |
| 13.75 | `TestCheckIntegration_GoldenCorpus` | `check_integration_test.go:240` | yes | `SeedCorpus` |
| 12.21 | `TestSmokeHealthz` | `smoke_test.go:28` | no | starts its own Postgres container (`smoke_test.go:33`) |
| 11.87 | `TestOpenAPISecurity_MatchesEnforcement` | `openapi_security_test.go:207` | no | one leaf sends every operation with every kind of credential, one request after another (API-8 in section 7) |
| 11.25 | `TestResendVerification_Authenticated` | `auth_email_verification_test.go:215` | no | Inbucket container start |
| 10.22 | `TestDryRun_StatementTimeoutAnswersTimeLimit` | `dry_run_failure_test.go:101` | yes | real 10 s statement timeout |
| 9.37 | `TestResendVerification_RateLimit` | `auth_email_verification_test.go:326` | no | Inbucket container start |
| 6.78 | `TestResendVerification_RefusesDisabledAccount` | `disabled_account_test.go:254` | no | Inbucket container start |
| 5.35 | `TestNLSearchHandler_InvalidCursor` | `ai_test.go:1096` | yes | first database test: includes the shared container start and template migration |
| 4.07 | `TestLogin_AccountLockout` | `auth_lockout_test.go:38` | no | `time.Sleep(3 * time.Second)` (`auth_lockout_test.go:75`) for a 2 s lockout |
| 3.26 | `TestKeyScope_ThroughServer` | `key_scope_integration_test.go` | no | eight subtests |
| 2.79 | `TestChannelConfig_ParseErrors` | `channels_test.go` | no | 107 cases |
| 2.30 | `TestChannelMutations_RequireAdmin` | `channels_test.go` | no | |
| 2.17 | `TestReplayDelivery_429_ProblemJSON` | `deliveries_test.go` | no | |
| 1.91 | `TestSCIMConfig_RBAC` | `scim_admin_test.go` | no | |
| 1.86 | `TestDeliveries_CrossOrgIsolation` | `deliveries_test.go` | no | |
| 1.85 | `TestOrgSuspension_InvitationAcceptRefused` | `org_suspension_test.go` | no | |
| 1.82 | `TestAudit_IdentityLinking` | `oauth_oidc_test.go` | no | |

### Cost of per-test setup

Tests grouped by how they get an authenticated caller. Groups come from an `awk` over `*_test.go` that marks a test `reg` when its body calls `doRegister`/`doLogin` or a helper that does (the helper list is in section 3), `tok` when it calls `IssueAccessToken`, `newSecurityFixture` or `newCompleteCheckFixture`, `dbonly` when it makes a database another way, `nodb` otherwise. Elapsed per test from the baseline, tests over 5 s left out:

| Group | Tests | p25 s | Median s | p75 s |
|---|---|---|---|---|
| `reg`: real register and login over HTTP | 658 | 0.66 | 0.83 | 1.04 |
| `tok`: user created through the store, token signed directly | 51 | 0.35 | 0.46 | 0.59 |
| `dbonly` | 188 | 0.47 | 0.68 | 0.92 |
| `nodb` | 291 | 0 | 0 | 0.03 |

The groups do different work in different fixtures, so the gap between `reg` and `tok` medians (about 0.37 s) is not an estimate of what registration and login cost. A cleaner probe is in the serial phase, where nothing else ran: `TestAdminFeeds_RequiresAuth` (database, server, one request, no login) took 0.06 s, and the eight `TestAdminFeeds_*` cases that register once and log in once took 0.15-0.21 s (median 0.185 s). The difference, 0.09-0.15 s (median 0.125 s), includes registration, login and the authenticated handler's own work. Both auth handlers run Argon2id with 19 MiB and 2 iterations (`internal/auth/hash.go:17-19`; register `internal/api/auth.go:157`, login `:360`).

How many tests register and log in: 556 top-level test bodies call `doRegister` or `doLogin` directly, 481 call both (Astra's command B), and more go through the wrapper helpers in section 3. The `reg` group above (663) is a looser grouping.

**What a caller helper would save is not known from this log.** No defensible package-level estimate follows from the probe, because parallel tests compete for CPU and the database in ways the probe does not show. The proposal (API-5, section 7) is therefore to pilot the helper on one resource family and compare that family's elapsed before and after, before converting more files.

The per-test database and server are not expensive in the two serial examples: `NewTestDB`, the server and one request took 0.06 s in `TestAdminFeeds_RequiresAuth` and in `TestRequireSiteAdmin_UnknownUser_500`. That does not isolate the database's cost (`NewTestDB` creates and drops a database and opens two pools, `internal/testutil/postgres.go:118-176`), and its cost under parallel load was not measured. DB-free tests that build a server have a median elapsed of 0 s, so building the router is cheap.

### CI shards

`.github/workflows/ci.yml:48-51,74` split this package with `-run '^Test[A-I]'` and `'^Test[J-Z]'`. From `$B/go-test-list.txt`: 544 and 655 top-level tests, and no test outside both.

| Shard | Top-level tests | Serial tests | Serial s | Parallel s (paused subtests counted under their top-level test) |
|---|---|---|---|---|
| A-I | 544 | 45 | 94.79 | 372.83 |
| J-Z | 655 | 46 | 6.43 | 491.94 |

Source: Astra's command A (section 2, the parallel-phase paragraph). The split concentrates 94.79 of the 101.22 serial seconds in A-I. The baseline has no 4-slot and no `-race` measurement, so it cannot say how far apart the two shards' CI durations are. Recorded CI durations of 4 to 4.5 minutes per API shard (`DECISIONS.md` D4) include build time and `-race`. Recommendation for the `infra` session: reassess the shard balance from CI test logs after API-1 lands, not before.

## 3. Fakes and helpers

### Fakes

Usage counts are distinct top-level tests that build or use the fake, including callers through the provider fixture table (`provider_sign_in_test.go:45-53`). Astra's reply holds the PowerShell command that counted them. It has one `-cmatch` pattern per fake over the bodies of all `func Test` functions.

| Fake | Where | Tests | Matches the real upstream? | Duplicates |
|---|---|---|---|---|
| GitHub OAuth server | `oauth_github_test.go:22-49` | 17 | Field names and types of `/user` and `/user/emails` match the decoders at `oauth_github.go:14-25,66-118`. The token endpoint answers JSON. GitHub answers form-encoded by default, and `golang.org/x/oauth2` accepts both, so the default format is never exercised. The fake does not check the request method or `Authorization` header. | A second copy with an unverified primary email, `oauth_github_test.go:593-623` (1 test) |
| Google OIDC server | `oauth_google_test.go:28-109` | 17 | Real RSA signing, discovery, JWKS, correct claim names, boolean `email_verified`. Omits `scope` in the token response and the optional `name` claim, always sends a verified email, accepts any token request. | Same job as `testutil.MockOIDC` |
| `testutil.MockOIDC` | `internal/testutil/mock_oidc.go:20-113` | 19 | Real signed tokens. Subject, audience, email and nonce match `oauth_oidc.go:24-27,149-191`. No `email_verified`. | Duplicates most of the Google server with other endpoint paths |
| RSA key generation in both OIDC fakes | `oauth_google_test.go:50`, `mock_oidc.go:50` | 36 fixture constructions (17 Google, 19 shared OIDC) | A 2048-bit key per fake per construction. Cost not visible in the baseline (folded into each test's elapsed). Tests that tell two providers apart may need distinct issuer keys. | |
| `ai.MockClient` and `countingLLM` | `internal/ai/mock.go:13-47`, `ai_test.go:1079-1101` | 24 | Matches the `LLMClient` result types (`internal/ai/ai.go:12`). Ignores the prompt; no Gemini protocol coverage, which is correct for handler tests. The AI tests assert persisted rows and seeded data, not only the fake's output. | |
| Inbucket SMTP container | `internal/testutil/smtp.go:21-60`, via `auth_email_verification_test.go:46-68` | 3 | Real SMTP. The builder drops the mailbox URL, so none of the three tests checks that a message arrived or what it says. | |
| Ambient SMTP at `localhost:1025` | `auth_password_reset_test.go:33-34,415-416,527-528` | 14 use these fixtures | Not a fake: these servers point at whatever listens on the host's port 1025 (the dev Compose file's Mailpit, when it runs). The baseline shows real delivery attempts that failed: 10 `send-verification: send email failed` warnings (registration sends verification mail, `auth.go:203-205`) and 5 `forgot-password: send email failed` warnings against `:1025` (`rg -c 'WARN send-verification: send email failed.*:1025' $B/internal-api.jsonl`, and the same for `forgot-password`). Production logs the failure (`auth_password_reset.go:156-164`), so the tests pass either way, and on a developer machine with Mailpit up they send real mail into it. Not hermetic. | |
| Webhook receivers | `channel_test_notification_test.go:165-202,208-237,243-289,295-302`, `channel_signing_secret_test.go:294-305` | 9 | Empty 200 or 500, capture headers and body. Correct for the status-based delivery contract (`internal/notify/webhook.go:157-161`). | The payload receiver (`channel_test_notification_test.go:295`) overlaps the signed receiver |
| Synthetic EPSS server | `check_integration_test.go:198-221` | 1 | 200 `application/gzip` with the CSV fields and metadata line; runs the real adapter. Does not reproduce the upstream redirect (`internal/feed/epss/adapter.go:58-61`). | |
| Lockout store fake | `lockout_test.go:15-58` | 8 | **Does not match the store.** One shared counter for every email, where the real queries are per email (`internal/store/queries/auth.sql:89-106`). See section 4. | |

### Server builders

About 40 package-local builders and 112 inline `NewServer` calls (command in section 1). Call sites per builder: `grep -E "\b<name>\(" *_test.go \| grep -vc "func <name>("`.

| Builder | Calls | Config it sets beyond the defaults | Deps |
|---|---|---|---|
| `newRegisterServer` (`auth_test.go:88`) | 366 | JWT secret, registration `open`, Argon2 5, pending-token TTL, SSO key | none |
| `newMFAServer` (`auth_mfa_test.go:33`) | 136 | the above plus e-mail OTP TTL and rate, challenge attempts | none |
| `newAuthTestServer` (`middleware_auth_test.go:54`) | 58 | JWT secret only; **discards `NewServer`'s error** (`:59,61`) | none |
| `newSSOServer` (`sso_test.go:27`) | 28 | `newRegisterServer`, then sets the SSO key after construction | none |
| `newSavedSearchTestServer` (`saved_searches_test.go:27`) | 24 | JWT, `open`, Argon2 5 | none |
| `newCVETestServer` (`cves_test.go:614`) | 21 | `newRegisterServer`, plus register and login | none |
| `newAITestServer` (`ai_test.go:28`) | 19 | JWT, `open`, Argon2, AI quotas and cache TTLs | `LLM` |
| `newOIDCTestServer` (`oauth_oidc_test.go:26`) | 17 | JWT, Argon2, external URL, `open`, pending TTL, SSO key | `EventWriter` |
| `newAuditServer` (`audit_integration_test.go:24`) | 16 | `newRegisterServer`, then sets `auditWriter` | audit writer |
| `newPasswordResetServer` (`auth_password_reset_test.go:24`) | 11 | JWT, `open`, Argon2, reset TTL and rate, SMTP `localhost:1025`, external URL | none |
| `newIngestTestServer` (`ingest_test.go:22`) | 11 | `newRegisterServer`, plus register and login | none |
| `newGoogleTestServer`, `newGitHubTestServer` | 11, 10 | provider config, frontend URL | `EventWriter` |
| `newRBACServer` (`middleware_rbac_test.go:39`) | 9 | JWT only | none |
| `newEmailVerificationServer` (`auth_email_verification_test.go:23`) | 8 | JWT, `open`, Argon2, verification TTL and rate, external URL; creates its own DB | none |
| `newSCIMTestServer` (`scim_roles_test.go:17`) | 7 | Argon2 1 only | none |
| `newCORSServer`, `newDBFreeTestServer`, `newNilDBServer` | 6, 5, 11 | nil store | none |
| `newPrivateDestServer`, `newMFALockoutServer`, `newPasswordResetMFAServer`, `newRegisterServerWithSecrets`, `newLockoutServer`, `newAuditSSOServer`, `newAuditOIDCTestServer`, `newServerWithoutEncryptionKey` | 1-6 each | variations of the above | |
| `new*Env` / `new*Fixture` (`newSCIMAdminEnv` 21, `newSCIMUserTestEnv` 25, `newSCIMGroupTestEnv` 21, `newSecurityFixture` 22, `newCompleteCheckFixture` 31, `watchlistFixture` 13, `newSCIMAuditTestEnv` 10, `newChannelRedactionFixture` 9, `newDryRunFixture` 8, `newWhoamiFixture` 7, `newExpandAPIFixture` 7, `newSCIMTestEnv` 7, `setupAuditAPIOrg` 7, `setupSecurityEventsTest` 4) | | build a server and test data together | |

Differences between builders are a handful of config fields and three optional dependencies (event writer, audit writer, LLM). The JWT secrets differ by builder and nothing depends on their values. One builder with options would replace all of them. One trap for that builder: some tests depend on a zero value in the config. `newSecurityFixture` raises `MFAEmailOTPMaxPerHour` and `EmailVerificationMaxPerHour` because the zero value refuses every request (`openapi_security_test.go:99-101`), and some tests may rely on that refusal. Each conversion has to check this.

### Authentication helpers

- `doRegister` and `doLogin` (`auth_test.go:44,71`) drive the real handlers. Helpers that wrap them, with their call sites: `setupAdminMFATest` 28, `newCVETestServer` 21, `newSCIMAdminEnv` 21, `setupOIDCConnection` 15, `watchlistFixture` 13, `pendingCookie` 12, `newIngestTestServer` 11, `newChannelRedactionFixture` 9, `loginForRefresh` 9, `newDryRunFixture` 8, `signInAdmin` 8, `setupAuditAPIOrg` 7, `fullSessionCookies` 6, `loginForPendingToken` 5, `fullTOTPLogin` 5, `setupSSOWithDomains` 5, `inviteAndLogin` 4, `addOrgMemberAndLogin` 3, `testLoopbackChannel` 2. Command: an `awk` listing every non-`Test` function whose body calls `doRegister`/`doLogin`, then the call-site `grep` above for each.
- The flow without HTTP already exists in three forms: `admin_version_test.go:22-36` (`CreateUser` with `"fakehash"`, `SetFirstSiteAdmin`, `auth.IssueAccessToken`), the same in 18 files (67 `IssueAccessToken` sites), and `newSecurityFixture` (`openapi_security_test.go:45-104`), which also creates an org, its owner and API keys per role. None of these is shared; each file repeats it.
- Registration and login do more than create a user and a session. A helper that replaces them may skip a side effect only where the test does not depend on it:

  | Side effect | Where |
  |---|---|
  | First-user-only org bootstrap (`"<display name>'s Organization"`) and site-admin promotion | `internal/api/auth.go:118-139,182-197` |
  | Password hash and display name, where later operations use them (change password, re-authentication) | `auth.go:157-183,360` |
  | E-mail verification token and mail | `auth.go:203-205` |
  | Lockout counter reset on success | `auth.go:399-405` |
  | Pending sign-in steps (MFA, forced reset) and remembered devices | `auth.go:410-470` |
  | Last-login time, success event, session cookies, refresh-token row | `auth.go:497-556`, `auth_mfa.go:495-505` |
  | Signing secret of the server under test and the user's current `token_version` | `disabled_account_test.go:46-53,262-264`, `auth_mfa_test.go:3246-3247` |

  Convert only tests whose precondition is "an authenticated user with this membership and role". Keep the real flow wherever an assertion depends on one of these effects.

Tests that go through the real register and login: 663 by the grouping in section 2; 556 test bodies call `doRegister` or `doLogin` directly, and the rest go through the wrapper helpers. Of these, about 150 are in files whose subject is authentication (`auth_test.go`, `auth_mfa*_test.go`, `auth_session_test.go`, `auth_password_reset_test.go`, `auth_email_verification_test.go`, `auth_sign_in_state_test.go`, `auth_lockout_test.go`, `disabled_account_test.go`, `middleware_csrf_test.go`, `oauth_*_test.go`, `sso_test.go`): they keep the real flow until each is read. About 460 are in resource files (`orgs`, `alert_rules`, `channels`, `watchlists`, `ai`, `saved_searches`, `reports`, `groups`, `apikeys`, `deliveries`, `tier_gating`, `alert_events`, `feeds`, `audit_integration`, `channel_test_notification`, `audit_log`, `cves`, `ingest`, `scim_admin`, `watchlists_replace` and smaller ones) and need an authenticated caller only. The per-file split comes from an `awk` that counts, per file, the tests whose body calls `doRegister` or `doLogin`.

### Request helpers and the CSRF header

74 per-endpoint helpers (`doCreateOrg`, `doPatchChannel`, `doCreateWatchlist`, ...) each build a request, set the `Cookie` header with `access_token=`, `Content-Type` and `X-Requested-By`, and send it. Other tests set the same three headers inline: 85 `X-Requested-By` sites in 72 tests, 164 `Set("Cookie", "access_token="` sites in total. Command: `grep -E 'Set\("Cookie", "access_token="' *_test.go \| wc -l`. One generic helper, `authedRequest` (`auth_mfa_test.go:671-685`), has 95 call sites, all in the MFA files. 367 `req, _ := http.NewRequest...` sites drop the constructor's error (`grep -cE ', _ :?= http\.NewRequest' *_test.go`).

### `internal/testutil` helpers this package could use and does not

- `testutil.GoldenPatch`/`SeedCorpus` are used. `MustCreateUser`/`MustCreateOrg` (`internal/testutil/must.go`) are used at 133 `CreateUser`/`MustCreateUser` sites in 30 files, mixed: many call `db.CreateUser` and check the error by hand.
- `CapturedLog.JSONRecords`: `TestRequireSiteAdmin_UnknownUser_500` (`middleware_site_admin_test.go:250,277`) reads the whole buffer with `strings.Contains`, which `dev/testing-pitfalls.md` §16 warns against.
- `TestSmokeHealthz` starts its own Postgres container instead of calling `NewTestDB`. That container carries no owner labels (`smoke_test.go:33-39` passes no `testutil.OwnerOption`), so a binary killed during that test leaves it running. The sweep in `internal/testutil/owner.go` would not remove it (`docs/testing/testcontainers-leftover-containers.md`, "Fix: owner-liveness sweep").

## 4. Tests that cannot fail

Found by Astra (turn 1), static control-flow analysis, each with file and line. This session read the code of `TestCreateAlertRule_TierLimit_ProblemType`, `TestMiddleware_Recoverer_CVEPanic` and `TestCreateInvitation_MemberCannotInviteAsAdmin` and confirms those three. The others are unconfirmed until a fix unit reads each one, and each fix gets a break test (`CAMPAIGN.md` section 7).

### Tests whose assertion a broken implementation still passes (17)

| Test | Why it cannot detect the regression its name claims |
|---|---|
| `TestCreateAlertRule_TierLimit_ProblemType` (`alert_rules_test.go:2390-2418`) | Creates a first rule; checks the problem type only if the answer happens to be 403. Success, 404 and 500 all pass. |
| `TestCreateWatchlist_TierLimit_ProblemType` (`watchlists_test.go:1327-1359`) | Same pattern with a first watchlist. |
| `TestCreateChannel_TierLimit_ProblemType` (`channels_test.go:1478-1506`) | Same pattern; the channel is a webhook, which the free tier allows. |
| `TestTierMiddleware_InjectsResolver` (`middleware_tier_test.go:19-53`) | Checks only that GET org returns 200. That handler does not read the resolver (`orgs.go:82-105`). |
| `TestTierMiddleware_ResolverHasCorrectTier` (`middleware_tier_test.go:81-118`) | Skips its response checks on any non-200, then builds its own resolver from the database. A missing middleware gives 500 and the test passes. |
| `TestMiddleware_Recoverer_CVEPanic` (`smoke_test.go:469-511`) | The discover handler returns 503 on a nil store (`sso.go:594-597`), so nothing panics. Removing the recoverer changes nothing. |
| `TestMiddleware_RequestID_404` (`smoke_test.go:448-467`) | The path it requests is served by the SPA fallback (`spa.go:20-39`); no 404 path runs. |
| `TestPathTraversal_CVEEndpoint`, `TestNullByte_CVEEndpoint` (`smoke_test.go:370-418`) | Nil-store, unauthenticated server; the test rejects only 200, which the auth middleware already prevents. The CVE handler never runs. |
| `TestEmailOTPConfirm_AlreadyEnrolled` (`auth_mfa_test.go:2695-2721`) | Accepts 409 or 401 with no valid challenge; without the already-enrolled check the missing challenge still gives 401. |
| `TestCreateInvitation_MemberCannotInviteAsAdmin` (`orgs_test.go:823-849`) | The route requires admin (`server.go:352-356`), so the member is refused before the handler compares roles (`orgs.go:516-525`). |
| `TestUpdateMemberRole_CannotExceedCallerRole` (`orgs_test.go:465-503`) | The owner assignment is refused by validation before the role comparison (`orgs.go:272-291`). |
| `TestGoogleCallback_InvalidState`, `TestGoogleCallback_MismatchedStateCookie` (`oauth_google_test.go:628-651,776-800`) | Without a nonce cookie the later nonce check also returns 400. |
| `TestOIDCFlow_CSRFMismatch` (`oauth_oidc_test.go:274-299`) | Sends no state cookie, so it tests the missing-cookie path, not the comparison. |
| `TestResendVerification_AlreadyVerified` (`auth_email_verification_test.go:462-496`) | Checks 200 only; with SMTP off, an unwanted token can be created and the answer is still 200. |
| `TestEmailOTPSetup_ReissuesPendingTokenTTL` (`auth_mfa_test.go:1052-1095`) | Checks only that a cookie is present; an unchanged token or a wrong expiry passes. |

`tier_gating_test.go:16-169` already sets up a real tier denial; the three `TierLimit_ProblemType` tests can share that setup.

### Tests that assert their own fake (3), for Sam

`TestDBLockout_CaseInsensitive`, `TestDBLockout_DifferentEmails` and `TestDBLockout_AdminUnlockWorks` (`lockout_test.go:158-224`) run the real lockout manager against `mockLockoutStore`, which keeps one counter for all emails. Removing email normalisation still locks; "different emails" never uses a second email; "admin unlock" resets the fake's fields by hand and never calls the real unlock. The store methods they stand in for, `RecordLoginFailure`, `RecordLoginSuccess` and `GetLoginLockoutState`, have no direct test in `internal/store` (section 6). Under `CAMPAIGN.md` section 7 these are reported and not changed by this session.

### Narrower gaps (13 tests, and one group of 7)

- Status-only or "anything but X" assertions: `TestChannelTest_RequiresAdmin` (`channel_test_notification_test.go:465-494`, ignores the invitation's errors), `TestRevokeAPIKey_Idempotent` (`apikeys_test.go:403-415`, fails only on 500), `TestCreateChannel_EmailHeaderInjection` (`channels_test.go:990-1045`, rejects only 201), `TestAIHandlers_CrossOrgIsolation/OwnOrgWorks` and `TestSavedSearch_CrossOrgIsolation/OwnOrgWorks` (`ai_test.go:940-947`, `saved_searches_test.go:1204-1211`, accept anything but 403), `TestRequireAuthenticated_AuthHeaderNoBearerPrefix` (`middleware_auth_test.go:230-252`, no cookie, so the fallback it names is not tested), `TestConcurrentRecoveryCodeUse` (`auth_mfa_integration_test.go:705-734`, counts successes only; medium confidence).
- Mail never checked: `TestResendVerification_Authenticated` provisions Inbucket and checks only 200; `TestMFAChallengeEmailOTP` and `TestEmailOTPSetup` check only 200 with no SMTP configured; `TestFullEmailOTPLoginFlow` and `TestEmailOTPConfirm` insert the challenge by hand, so they cannot show that setup made a usable one; `TestEmailOTPConfirm_WrongCode` does not check that setup created a challenge.
- Disabled account and stale token not separated: disabling a user also increments `token_version` (`internal/store/queries/admin_users.sql:7-9`), and the handlers refuse on either (`auth_mfa.go:439-449,1396-1402`). These seven tests therefore cannot show which check refused: `TestMFAVerify_RefusesUserDisabledAfterSignIn`, `TestEnrollment_RefusesDisabledUser`, `TestEnrollment_RefusesAccessTokenOfDisabledOrStaleAccount`, `TestMFAManagement_RefusesAccessTokenOfDisabledOrStaleAccount`, `TestChangePassword_RefusesAccessTokenOfDisabledUser`, `TestChangePassword_PendingResetRefusesDisabledUser`, `TestMFAChallenge_RefusesInvalidatedPendingSession` (`auth_mfa_test.go:3560-3927`). `disabled_account_test.go` shows the separation: `createDisabledUser` disables through the normal store operation and reloads the user, `currentAccessToken` signs with the current version (`disabled_account_test.go:26-53`), and `TestMe_RefusesAccessTokenOfDisabledOrStaleAccount` builds the stale token as a separate case (`:184-203`).

### Lead not confirmed

The phase-11 report (`dev/test-coverage-reports/2026-03-18-phase11-mfa-consolidated.md:163-168`) says MFA security events are never asserted because `newMFAServer` passes `ServerDeps{}`. That is out of date. `newMFAServer` still has no event writer, but `newMFAServerWithEvents` and `flushAndQueryEvents` (`auth_mfa_test.go:2538-2599`) read persisted events, and verification success and failure, enrollment and recovery-code events are asserted (`auth_mfa_test.go:2637-2650,2969-2972,3004-3007,3494-3497,3550-3553`; admin MFA at `admin_mfa_test.go:713-1066`). What remains true: an event writer is wired at 14 sites in 11 test files (`grep -nE 'EventWriter:\|eventWriter\s*=' *_test.go`), and the most-used builders (`newRegisterServer`, `newMFAServer`, `newAuthTestServer`) wire none. 23 of the 45 event types that `internal/api` emits are named in no test of this package (`comm -23` of the `secure.Event*` names in the non-test files against those in the test files): `EventAdminBulkRetryTriggered`, `EventAdminConfigReloaded`, `EventAdminUserDisabled`, `EventAuthAPIKeyUsedAfterRevoke`, `EventAuthAccountLocked`, `EventAuthAccountUnlocked`, `EventAuthPasswordChanged`, `EventAuthPasswordResetForcedCompleted`, `EventAuthPasswordResetReq`, `EventMFAAllMethodsRemoved`, `EventMFAChallengeExhausted`, `EventMFAChallengeRequested`, `EventMFADisableBlocked`, `EventMFAEmailOTPRateLimited`, `EventMFAEnrollmentFailed`, `EventMFAMethodRemoved`, `EventMFAOrgRequireAllDisabled`, `EventMFARecoveryCodeFailed`, `EventMFARecoveryCodeUsed`, `EventMFARememberDeviceIssued`, `EventSCIMAuthDisabled`, `EventSCIMAuthOrgMismatch`, `EventSCIMRateLimited`. This is a coverage gap rather than a test that cannot fail; it is listed for the orchestrator to place.

## 5. Duplicates

- **Nine state-machine tests are one table.** `TestPatchStateMachine_ActivatingDSLChange`, `_ActivatingNameOnly`, `_ActiveDSLChange`, `_ActiveNameOnly`, `_DraftEnableTrue`, `_ActiveDisable`, `_ErrorEnableTrue`, `_DisabledEnableTrue`, `_ActivatingDisable` (`alert_rules_test.go:923-1490`, about 40 lines each). Each makes a database, registers, logs in, creates a rule, sets its status through the store, sends one PATCH and checks the status; `_DraftEnableTrue` has its own setup (`alert_rules_test.go:1083-1110`). A table with nine named `t.Run` subtests keeps every case. **The subtests must not share an org**: each creates `validRuleDSL` with the same name (`alert_rules_test.go:102-107`), creation checks the org's rule count and refuses duplicate names (`alert_rules.go:252-268,334-337`), and the free tier allows five rules (`internal/tier/limits.go:24`). Each subtest keeps its own database and caller. The table saves lines, not time.
- **Per-endpoint "requires authentication" tests overlap one route-wide test.** `TestOpenAPISecurity_MatchesEnforcement` (`openapi_security_test.go:207`) calls every operation with no credentials and checks the answer against the spec. 14 per-endpoint tests named `*_Unauthenticated`, `*_RequiresAuth` or `*_NoAuth` assert a 401 on one route each (`grep -nE '^func Test[A-Za-z]*_(Unauthenticated\|RequiresAuth\|NoAuth)' *_test.go`). They are not identical (some also check the problem body), so this is not a deletion proposal. They add little and cost a database each.
- **Two GitHub fakes** (`oauth_github_test.go:22` and `:593`) differ only in their user data. **Two OIDC providers** (`oauth_google_test.go:28`, `internal/testutil/mock_oidc.go`) do the same job.
- **74 request helpers** repeat the same header code (section 3), and about 40 server builders repeat the same `NewServer`/`httptest.NewServer`/two `t.Cleanup` lines.
- `TestCreate*_TierLimit_ProblemType` (3) duplicate the tier denial that `tier_gating_test.go` sets up properly, and cannot fail (section 4).

## 6. Placement

34 public `*Store` methods are called by `internal/api` handlers and by no test in `internal/store`. Command: list `^func \(s \*Store\) [A-Z]...` in `internal/store/*.go`, keep those with no `\.<Method>\(` in `internal/store/*_test.go` and one in the non-test files of `internal/api`. `dev/testing-pitfalls.md` §7, "Direct tests for every public store method", requires a direct test for each:

`AdminForcePasswordReset`, `AdminGetDeliveryByID`, `AdminGetOrgByID`, `AdminGetOrgUsage`, `AdminGetUserByID`, `AdminListAuditEntries`, `AdminListDeliveries`, `AdminListOrgs`, `AdminListUsers`, `AdminUnlockUser`, `ClearForcePasswordReset`, `ConsumePasswordResetToken`, `CountRecentEmailVerificationTokens`, `GetCVEVersionRanges`, `GetGroupIfActive`, `GetIdentityByProviderAndUser`, `GetLoginLockoutState`, `GetOrgInvitationByID`, `GetOrgMemberRoleAndStatus`, `GetUserAuthStatus`, `HasPendingInvitation`, `IsOrgOwner`, `IsUserEnabled`, `ListFeedFetchLogsPaginated`, `ListIdentitiesByProviderAndUsers`, `PauseFeed`, `RecordLoginFailure`, `RecordLoginSuccess`, `RemoveSCIMManagedGroupMember`, `ResumeFeed`, `UpdateSCIMGroup`, `UpdateUserDisplayName`, `UpdateUserEmail`, `UpdateUserProfile`.

The ones with SQL filtering or pagination, which the HTTP tests here cover only through the full stack: `AdminListAuditEntries`, `AdminListDeliveries`, `AdminListOrgs`, `AdminListUsers`, `ListFeedFetchLogsPaginated`, `GetCVEVersionRanges`. Some have substantial integration coverage here: the lockout methods through `TestLogin_AccountLockout` and the MFA lockout flow, which reads `GetLoginLockoutState` directly (`TestMFAVerify_SuccessResetsFailures`, `auth_mfa_lockout_test.go:181-214`), besides the fake in section 4.

Moving tests out of this package would save nothing measurable: the API tests that cover these methods also verify the handlers, and they stay. What is missing is direct store tests (a database and direct calls, no server, no login; their cost was not measured). That work belongs to the `store-data` area; this session proposes it to the orchestrator and changes nothing in `internal/store`.

## 7. Findings

Ranked by cost. Measured costs are seconds of one baseline run of this package (no `-race`). Where the saving cannot be read from the log, the row says so and ranks the finding as an investigation after the measured ones.

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| API-1 | performance | **79.17 s serial, 57% of the package's 138.7 s**; all in CI shard A-I | 4 `SeedCorpus` tests, serial because `SeedCorpus` calls `t.Setenv` (section 2) | Infra helper H1: a corpus-only template seeded once per binary, and a private clone per test; no `t.Setenv`. Then make the four tests parallel. The API fixtures add users, org settings, feed cursors and case data to their own clone: the complete check fixture writes cursors and the no-cursor case needs them absent (`check_integration_test.go:38-56,240-248,486-500`), and the CVE fixtures register the same account (`cves_test.go:614-619`). | `cves_test.go`, `cves_fix_status_test.go`, `check_integration_test.go`, `openapi_security_test.go` (`newSecurityFixture` makes its own database, `:45-67`; it needs a way to start from the seeded clone while its other callers keep the default) | Low. The saving is moving the seed out of the serial phase and paying it once, not removing it; measure it including the wait for the first seed. |
| API-2 | performance | 10.22 s serial | `TestDryRun_StatementTimeoutAnswersTimeLimit` waits for the production 10 s statement timeout (`internal/alert/dryrun_tx.go:20`) while replacing the default logger | Needs a way to set the dry-run timeout from this package. `internal/alert/export_test.go:18-20` has a hook, but it is visible only to `internal/alert`'s own tests. An exported option is a change in `internal/alert` (alert-notify area) for the orchestrator to decide. Keep the default-timeout coverage in `internal/alert/dryrun_tx_test.go:19`. | `dry_run_failure_test.go`, plus `internal/alert` | Medium: an option on a production type for tests |
| API-3 | performance | 2.33 s serial, plus 0.52 s | 3 `TestGetCVE_*` tests serial because `GoldenPatch(t, "nvd", ...)` calls `t.Setenv` (`cves_test.go:1040,1078,1103`); `TestGetCVE_ReturnsEveryRangeAndVersionField` uses no golden fixture and is serial for no stated reason | H2 for the three; check the fourth for shared state and make it parallel | `cves_test.go` | Low |
| API-4 | performance | 1.70 s serial | 10 `TestAdminFeeds_*` tests serial with no reason given; two register a feed in the process-wide registry and reset it in cleanup, the list tests and the trigger handlers read the registry (section 2) | Keep the registry writers serial; make readers parallel only where the registry lifecycle allows, case by case | `feeds_test.go` | Low |
| API-5 | performance (investigation) | Unmeasured. Serial probe: 0.09-0.15 s more per case that registers and logs in (section 2). 556 test bodies call `doRegister`/`doLogin` directly, more through helpers. CI runners have 4 vCPUs, where per-test costs weigh more. | Both handlers run Argon2id (19 MiB, 2 iterations) | A package-local caller helper: user, org and membership through the store, token signed with the server's own secret and the user's current `token_version`. Convert only tests whose precondition is an authenticated user with a given membership and role (section 3, the side-effect table); auth files keep the real flow. **Pilot on one resource family first** and compare its elapsed before and after, then decide on the rest. | new helper file in `internal/api`, then resource test files (section 8) | Medium: a test that depends on a side effect of registration or sign-in changes meaning. Each conversion checks the case set before and after. |
| API-6 | performance, helper | 12.21 s parallel test holding a slot; one extra container; leftover risk | `TestSmokeHealthz` starts its own Postgres container without owner labels (`smoke_test.go:33-39`) | Use `testutil.NewTestDB` | `smoke_test.go` | Low |
| API-7 | performance | 3 container starts in tests of 11.25, 9.37 and 6.78 s, each holding a slot | 3 Inbucket containers, one per test (`newEmailVerificationServerWithSMTP`) | Infra helper H4: one SMTP sink per binary with a mailbox reader that isolates each test's mail (registration already sends verification mail, `auth.go:203-205`, so a resend test must tell its message from the registration's and from concurrent tests'). Then assert receipt in `TestResendVerification_Authenticated`. `TestResendVerification_RefusesDisabledAccount` needs working SMTP as its precondition; keep that. | `auth_email_verification_test.go`, `disabled_account_test.go` | Low |
| API-8 | performance (investigation) | 11.87 s parallel test | `TestOpenAPISecurity_MatchesEnforcement` sends the whole operation matrix one request after another (`openapi_security_test.go:207-231`) | Measure where its time goes (fixture or requests). Keep the matrix; if the requests dominate, run independent operations as parallel subtests | `openapi_security_test.go` (after API-1's change to the same file) | Low |
| API-9 | performance (experiment, CI) | the parallel phase is 23.9 tests running per second at a default `-parallel` of 24 here, 4 on CI runners | section 2, parallel-phase paragraph | For the `infra` session: measure this package at a different `-parallel` before changing `ci.yml`; the limiting resource is not known | `.github/workflows/ci.yml` (not this area) | Medium: more concurrent connections and Argon2 memory on the runner |
| API-10 | performance | 4.07 s parallel test | `time.Sleep(3 * time.Second)` for a 2 s lockout (`auth_lockout_test.go:25-26,75`). `locked_at` comes from the database's `now()` (`internal/store/queries/auth.sql:93-97`) and the check uses Go's `time.Since` (`lockout.go:63-69`), so the test already depends on the offset between the two clocks (`dev/testing-pitfalls.md` §16). | No change until it is decided whether real elapsed time is part of this test's contract. A shorter sleep lowers its tolerance of clock offset; moving `locked_at` back in the fixture is cheaper but tests something else. | `auth_lockout_test.go` | n/a |
| API-11 | cannot-fail | 17 tests | section 4, first table | Make each test reach the code its name claims (real tier denial, a real panic route, both cookies, an existing challenge, ...), each with a break test | see units API-U6a-f | Low; strengthening only |
| API-12 | cannot-fail (own fake) | 3 tests, for Sam | `lockout_test.go:158-224`, section 4 | Report to Sam. Proposal: a per-email fake, or these cases against the real store | `lockout_test.go` | Sam decides |
| API-13 | cannot-fail | 13 tests and a group of 7 | section 4, narrower gaps | Tighten assertions. For the disabled-account group: disable through the normal store operation, reload the user, issue a current-version token, and test the stale version as a separate case (`disabled_account_test.go:26-53,184-203`) | see units API-U6a-f | Low |
| API-14 | inconsistency, helper | about 40 builders, 112 inline `NewServer` calls in 90 tests | section 3, server builders | One builder with options (config overrides, event writer, audit writer, LLM), adopted file by file with API-5 | the same files as API-5, then the auth files | Low, if each conversion checks zero-value config the test depended on |
| API-15 | duplicate, helper | 161 CSRF literals; 74 request helpers; 367 dropped request errors | section 3, request helpers | One authenticated request helper (cookie, CSRF, content type, error checked) on the caller from API-5 | same as API-5 | Low |
| API-16 | duplicate | 9 tests, about 360 lines | `TestPatchStateMachine_*` (section 5) | One table with nine named subtests, each with its own database and caller; a PR of its own, after the caller conversion of that file, so the two changes can be reviewed apart | `alert_rules_test.go` | Low |
| API-17 | inconsistency | 2 OIDC fakes and 36 RSA key generations; 2 GitHub fakes | section 3, fakes | Infra helper H3; one configurable GitHub fake | `oauth_google_test.go`, `oauth_github_test.go`, `provider_sign_in_test.go` | Low |
| API-18 | inconsistency | 14 tests use fixtures that point at the host's port 1025; 15 failed delivery attempts in the baseline | section 3, fakes | Route the delivery-capable cases to the H4 sink. An empty SMTP config is not a general fix: the forgot-password path calls `notify.EmailSend` regardless (`auth_password_reset.go:138-166`, `internal/notify/email.go:35-64`) | `auth_password_reset_test.go` | Low |
| API-19 | placement | 34 store methods with no direct store test | section 6 | Direct tests in `internal/store` by the `store-data` session; handler coverage here stays | `internal/store` (not this area) | Low |
| API-20 | cannot-fail (coverage) | 23 emitted security event types never named in an API test | section 4, lead not confirmed | The builder option from API-14 makes the event writer cheap to wire; add assertions per emitting handler | auth, admin and SCIM test files | Low |
| API-21 | duplicate | 14 per-endpoint unauthenticated tests overlap a route-wide test | section 5 | No deletion. Fold into the route-wide test only where identical, else leave | various | Low |
| API-22 | hygiene | `newAuthTestServer` drops `NewServer`'s error (58 call sites); `TestRequireSiteAdmin_UnknownUser_500` reads the whole log buffer | `middleware_auth_test.go:59,61`; `middleware_site_admin_test.go:277` | Check the error; select records with `JSONRecords` | `middleware_auth_test.go`, `middleware_site_admin_test.go` | Low |

### Helper requests for the `infra` session

| ID | Helper | Call sites here | Elsewhere |
|---|---|---|---|
| H1 | A corpus-only database template, seeded once per binary with `SeedCorpus`'s data, and a private clone per test. No `t.Setenv` (set the NVD key once for the process, or pass it to the adapter). | 4 (`SeedCorpus`), plus `newSecurityFixture` needs a way to start from it | 16 other `SeedCorpus` call sites in the repository (`grep -rcE 'SeedCorpus\(' --include='*_test.go' .`) |
| H2 | `GoldenPatch`/`GoldenAdvisory` without `t.Setenv`, built once per feed per binary | 6 | callers in `internal/alert`, `internal/check` and others (count by the infra session) |
| H3 | `MockOIDC` options for Google's claims (`email_verified`, `name`, token-response `scope`) and Google's endpoint paths; one RSA key per binary, with distinct issuer keys available for tests that tell providers apart | replaces `googleMockServer`: 12 calls in `oauth_google_test.go`, 1 in `provider_sign_in_test.go`; 14 existing `NewMockOIDC` calls | |
| H4 | One SMTP sink per binary with a mailbox reader that isolates each test's messages (by recipient or a per-test address), or an in-process SMTP server | 3 now; the delivery-capable password-reset cases (API-18) | `internal/notify` and others (count by the infra session) |

## 8. Proposed fix units

PR-sized and file-disjoint while open at the same time. Units that touch the same file are sequenced, and each row names its predecessors. A unit that depends on an `internal/testutil` helper starts only once that helper is on `origin/dev`.

| Unit | Findings | Files | Depends on | Expected saving |
|---|---|---|---|---|
| API-U1: corpus tests in parallel | API-1, API-3 | `cves_test.go`, `cves_fix_status_test.go`, `check_integration_test.go`, `openapi_security_test.go` | H1, H2 (`TestGetCVE_ReturnsEveryRangeAndVersionField` needs neither) | up to about 80 s of the 101.3 s serial phase moves out of it; measure, including the first seed |
| API-U2: serial feeds tests and the second Postgres container | API-4, API-6 | `feeds_test.go`, `smoke_test.go` | none | 12 s test shorter, 1 container; up to 1.7 s serial |
| API-U3: SMTP sink | API-7, API-18 | `auth_email_verification_test.go`, `disabled_account_test.go`, `auth_password_reset_test.go` | H4 | 2-3 container starts |
| API-U4a: caller helper, server builder, request helper; **pilot** on `orgs_test.go`, with before-and-after timing of that file's tests | API-5, API-14, API-15 | new `internal/api/testserver_test.go` (name to be chosen), `orgs_test.go` | none | measured in this unit; decides whether U4b-f go ahead |
| API-U4b: convert `groups_test.go`, `apikeys_test.go` | API-5, API-14, API-15 | those files | U4a merged and its measurement accepted | |
| API-U4c: convert `alert_rules*_test.go`, `alert_events*_test.go` | API-5, API-14, API-15 | those files | U4a | |
| API-U4d: convert `watchlists*_test.go`, `saved_searches_test.go`, `reports_test.go` | API-5, API-14, API-15 | those files | U4a | |
| API-U4e: convert `channels*_test.go`, `channel_*_test.go`, `deliveries_test.go` | API-5, API-14, API-15 | those files | U4a | |
| API-U4f: convert `ai_test.go`, `tier_gating_test.go`, `ingest_test.go`, `audit_*_test.go`, `scim_admin_test.go`, `org_*_test.go`, `middleware_tier_test.go`, `feeds_test.go` | API-5, API-14, API-15 | those files | U4a; U2 for `feeds_test.go` | |
| API-U5: state-machine table | API-16 | `alert_rules_test.go` | U4c | none (lines) |
| API-U6a: tier assertions | API-11 (tier rows), API-13 (channel rows) | `alert_rules_test.go`, `watchlists_test.go`, `channels_test.go`, `middleware_tier_test.go`, `channel_test_notification_test.go` | U4c, U4d, U4e, U4f, U5 | none (correctness) |
| API-U6b: smoke assertions | API-11 (smoke rows) | `smoke_test.go` | U2 | none |
| API-U6c: MFA and e-mail assertions | API-11, API-13 (MFA, e-mail and disabled-account rows) | `auth_mfa_test.go`, `auth_mfa_integration_test.go`, `auth_email_verification_test.go` | U3 | none |
| API-U6d: org, API key and AI assertions | API-11, API-13 (org, API key, cross-org rows) | `orgs_test.go`, `apikeys_test.go`, `ai_test.go`, `saved_searches_test.go` | U4a, U4b, U4d, U4f | none |
| API-U6e: OAuth assertions | API-11 (OAuth rows) | `oauth_google_test.go`, `oauth_oidc_test.go` | U7 | none |
| API-U6f: middleware assertions and hygiene | API-13 (bearer-prefix row), API-22 | `middleware_auth_test.go`, `middleware_site_admin_test.go` | none | none |
| API-U7: OIDC and GitHub fakes | API-17 | `oauth_google_test.go`, `oauth_github_test.go`, `provider_sign_in_test.go` | H3 | small |
| API-U8a-d: auth-file builders and event assertions, by builder family: (a) MFA `auth_mfa*_test.go`, `admin_mfa_test.go`; (b) `auth_test.go`, `auth_session_test.go`, `auth_password_reset_test.go`, `auth_sign_in_state_test.go`; (c) `oauth_*_test.go`, `sso_test.go`; (d) `middleware_*_test.go`, `scim_*_test.go` | API-14, API-20 | as listed | U4a; (a) after U6c; (b) after U3; (c) after U6e, U7; (d) after U6f | none (consistency) |
| API-U9 (pending decision): dry-run timeout | API-2 | `dry_run_failure_test.go`, plus `internal/alert` | an exported dry-run timeout option in `internal/alert`, decided by the orchestrator with the alert-notify session | 10 s serial |
| API-U10 (after U1): OpenAPI security matrix | API-8 | `openapi_security_test.go` | U1 | measured in the unit |

### Units that touch files claimed by other work

On 2026-12-14 these `internal/api` test files belonged to other work. The session fixing API contract defects claimed them for PRs #331, #332 and #333 and two more being built. That list is its expected set, not a confirmed diff. The orchestrator separately claimed the alert-event files for fan-out work. A unit that touches one of these files starts only after the work that claims it has merged. Each unit checks `gh pr list --base dev --state open --json number,title,files` again before it starts.

| Claimed files | Units that touch them |
|---|---|
| `cves_test.go` | API-U1 |
| `openapi_security_test.go` | API-U1, API-U10 |
| `alert_events_test.go`, `alert_events_feed_test.go`, `alert_events_expand_test.go` (fan-out claim as well), `alert_list_params_test.go`, `alert_rules_test.go`, `alert_rules_dry_run_unsaved_test.go` | API-U4c; API-U5 and API-U6a (`alert_rules_test.go`) |
| `dry_run_failure_test.go` | API-U9 |
| `watchlists_test.go`, `watchlists_replace_test.go` | API-U4d; API-U6a (`watchlists_test.go`) |
| `audit_api_key_test.go`, `org_ratelimit_test.go`, `middleware_tier_test.go` | API-U4f; API-U6a (`middleware_tier_test.go`) |
| `check_test.go`, `key_scope_integration_test.go`, `key_scope_inventory_test.go`, `contract_test.go`, `openapi_test.go`, `whoami_test.go` | no unit |

Units free of these claims: API-U2, API-U3, API-U4a, API-U4b, API-U4e, API-U6b to API-U6f, API-U7, API-U8a to API-U8d. API-U4f is free except for its three claimed files, which can be left to a later PR.

Those PRs change behaviour that existing tests may assert. The changes: problem types on the version check's two 503s and on cursor refusals; a date-only `date_to` that includes the whole day; 422 for `package_name` without an ecosystem; refusal of unknown `last_match_state` and rule status values; 413 instead of 400 for an oversized JSON body. A failure of a targeted run in those areas after one of their merges goes to the orchestrator. This session does not fix it.

Not proposed as units: API-9 (`infra` session), API-10 (needs a decision on the test's contract), API-12 (Sam decides), API-19 (`store-data` area), API-21 (no deletion).
