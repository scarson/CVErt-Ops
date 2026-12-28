# Test-suite audit campaign, 2026-12-14: rules for every session

This file is the working agreement for the audit of the tests in the default run (`go test ./...` and the Vitest suite in `web/`), the fix plans, and the fix PRs to `dev`. The orchestrator session ("Test suite audit and performance plan") owns it and may change it during the campaign. Child sessions read the live copy in the orchestrator's worktree at the start of each phase:

`C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3\dev\test-suite-audits\2026-12-14\CAMPAIGN.md`

The copy that lands on `dev` is the record of what the rules were.

## 1. What Sam asked for

An audit ranked by cost, then fixes, for:

1. **Performance.** Where wall-clock time goes per package and per test: container start, per-test template clones and pool creation, `testutil.SeedCorpus` where a hand-crafted `CanonicalPatch` or shared seeded state would do, tests that are serial and need not be (`t.Setenv`, `testutil.CaptureDefaultLog`), sleeps and polling on real timers, extra containers (SMTP, the Compose test in `docker/`), the size and split of `internal/api`, CI shard balance, the cost of `-race` in CI, and anything that makes a targeted run slower than needed.
2. **Inefficiency and redundancy.** Tests that duplicate another test's inputs and assertions. Tests that assert only what their own fake returned. Repeated arrange code that a table or a builder in `internal/testutil` would remove. Table cases written as copies of one function.
3. **Inconsistency.** Several fakes doing one job in different ways (HTTP servers, LLM clients, OIDC providers, mail sinks). Mixed assertion styles for the same kind of test. Fakes whose responses differ from the real upstream or from our own API. Tests that live in a package other than the one whose behaviour they verify (store behaviour tested only through the HTTP stack).
4. **Missing shared helpers.** Helpers copied between packages instead of living in `internal/testutil`, and helpers that exist there and are not used. The same question for setup shared between Vitest spec files.

## 2. Scope

In scope: every Go test in the default build of the root module (`go list ./...`, 45 packages), including `internal/testutil`, `migrations`, `docker` and `dev/cmd/capture-feeds`, and the Vitest suite (`cd web && npm run test:unit`).

Out of scope, do not run and do not change:

- The `keptingest` build-tag tests in `internal/alert` (`kept_ingest_*_test.go`). They read the kept full-ingest database. Its Docker volume `cvert-check-ingest-pgdata` is kept data and never scratch.
- `dev/prototypes/` (the DBSC prototype, a separate Go module that `go list ./...` does not include).
- Production code. A test problem that turns out to be a product defect is recorded and fixed in a separate PR under TDD (section 9).

Golden-file tests (`internal/feed/<adapter>/golden_test.go`) are in scope for performance and consistency and are never deleted or skipped. Captured upstream responses under `testdata` are never hand-edited.

## 3. Areas and owners

Each child session owns one area for the audit and for the later fixes. A session changes only files in its own area. The area table is in `README.md` in this directory.

`internal/testutil` has one owner, the `infra` session. Any other session that needs a new or changed helper there writes the request into its findings (what the helper does, the call sites it replaces, with counts) and the orchestrator assigns it to `infra`. Package sessions adopt a new helper only after the PR that adds it is on `origin/dev`.

Files changed by another session's open PR to `dev` belong to that session until the PR merges. Check with `gh pr list --base dev --state open --json number,title,files` before you start a fix unit.

### Files claimed by work outside the campaign

The session "Make orphan recovery track fan-out per event" is implementing a change that stores the delivery payload on the alert event (branch `claude/alert-fanout-on-event`, no PR yet at 2026-12-14 06:50 UTC). It sent this list and may extend it. No campaign session changes these files until that work has merged to `dev`. Inventory and findings may cover them. A fix unit that needs one of them is held, or sequenced with that session through the orchestrator.

- `migrations`: `alert_events_feed_seq_test.go`, and the new `000074_alert_events_fanout_payload.*` (renumbered from 000071 by the fan-out session after dev's browser-session migrations took 000071 to 000073) and `alert_events_fanout_payload_test.go`.
- `internal/store` tests: `alert_rule_test.go`, `alert_event_activation_test.go`, `alert_event_suspension_test.go`, `alert_event_feed_test.go`, `alert_event_expand_test.go`, `notification_delivery_test.go`, `retention_test.go`, and the new `alert_event_fanout_test.go` and `cve_snapshot_test.go`.
- `internal/alert` tests: `evaluator_test.go`, `activation_page_test.go`, `org_suspension_test.go`, `resolution_notification_test.go`, `reopen_event_test.go`, `match_inputs_recheck_test.go`, `watchlist_cve_test.go`, `late_binding_test.go`, `package_match_test.go`, and the new `fanout_payload_test.go`.
- `internal/notify` tests: `dispatcher_test.go`, `resolution_test.go`, `worker_test.go`, `testhelpers_test.go`, and the new `export_test.go` and `recovery_test.go`.
- `internal/api` tests: `alert_events_test.go`, `alert_events_feed_test.go`, `alert_events_expand_test.go`.
- Documents: `dev/testing-pitfalls.md`, `dev/implementation-pitfalls.md`, `CLAUDE.md`, `AGENTS.md`, `PLAN.md`. A campaign PR that must update a cited test name in one of these keeps its edit to the lines that name the test.

It does not change `internal/testutil`.

**Update, 2026-12-14 about 07:52 UTC.** The implementation moved to a new session, "Implement alert fan-out recorded on the event" (branch `claude/alert-fanout-impl-7f13e9`), which started then; its design and plan merged as PR #348 (`dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, section "Files this PR changes"). The claim above stands, and its list adds production files that a campaign unit might otherwise have touched: `internal/alert/evaluator.go`, `internal/notify/dispatcher.go` and `worker.go`, `internal/merge/pipeline.go`, `internal/store/alert_rule.go`, `notification_delivery.go` and `cve_snapshot.go`, and the store's query files. It announces its package runs to the orchestrator and sends one line when its PR merges.

**Update, 2026-12-14 08:47 UTC.** With that session's agreement, campaign PR #372 changed three tests in two of the held files (`internal/notify/worker_test.go`: `TestWorker_EmailChannel_InvalidSMTP`, `TestWorker_EmailDigestBranch`; `resolution_test.go`: `TestWorker_ResolutionEmailReachesSMTP`) and merged at 08:46 UTC. It was told the lines. The files stay held for everything else. That session reported at about 08:45 UTC that its fourth task had started, with whole-package runs of `internal/store` and `internal/alert` at its verification; it and the orchestrator tell each other before either starts a whole-package run of those packages.

**Update, 2026-12-14 about 15:00 UTC.** That session's implementation is done and in Codex review; whole-package runs of `internal/store`, `internal/alert` and `internal/notify` passed after its first round of fixes. Its PR now also changes, for a tenant-isolation fix to report digests that its coordinator approved: `internal/store/queries/report_channels.sql` and the generated file, `internal/store/report_channel.go`, `internal/store/scheduled_report.go`, `internal/store/report_channel_test.go` and `internal/notify/worker_test.go`. Campaign sessions leave those alone too. No campaign unit in flight touches them.

**Update, 2026-12-22 21:12 UTC. The fan-out work merged to `dev` as PR #540 at 16:23 UTC on 2026-12-22 (`31e69d57`); its claim on the files above has ended.** The general rule of this section now decides each file: at 21:11 UTC six other pull requests to `dev` were open (#539, #562, #565, #566, #568, #569), and #565 and #566 change several of the formerly held test files in `internal/store`, `internal/notify` and `internal/alert`. A campaign unit starts only when no open pull request changes its files. The `alert-notify`, `store-data` and `infra` sessions were told at 21:12 UTC.

The session "CVErt Ops agent accessibility assessment" is fixing API contract defects. At 2026-12-14 07:12 UTC it had two open PRs to `dev`, and the general rule above applies to their files until each merges:

- PR #331 (CVE search filter and version check): `internal/api/check_test.go`, `cves_test.go`, and `web/src/lib/api/schema.d.ts`.
- PR #332 (alert-event feed and rule list): `internal/api/alert_events_test.go`, `alert_events_feed_test.go`, `alert_list_params_test.go`, `alert_rules_test.go`, `alert_rules_dry_run_unsaved_test.go`, `dry_run_failure_test.go`, and `web/src/lib/api/schema.d.ts`.

Its reply (2026-12-14, about 07:16 UTC) lists the test files it expects to change in pull requests that were not open yet. This is its expected set, not a confirmed diff, and it sends the real list when each opens and one line when each merges. Campaign sessions leave these alone as well until then:

- `internal/api`: `watchlists_test.go`, `watchlists_replace_test.go`, `key_scope_integration_test.go`, `key_scope_inventory_test.go`, `audit_api_key_test.go`, `contract_test.go`, `openapi_security_test.go`, `openapi_test.go` (route data), `org_ratelimit_test.go`, `middleware_tier_test.go`, `whoami_test.go`. It will also add new test files to `internal/api`.
- `internal/store`: possibly a new `watchlist_replace_test.go`.
- `web`: only the generated `web/src/lib/api/schema.d.ts`. No Vitest spec file.

Confirmed lists for its four open pull requests (2026-12-14, about 07:32 UTC), which replace the expected set above for those pull requests:

- PR #331: `internal/api/check_test.go`, `cves_test.go`. **Merged at about 07:33 UTC (`1de302e9`); both files are released**, until the follow-up pull request below opens and takes `cves_test.go` again.
- PR #332: `internal/api/alert_events_feed_test.go`, `alert_events_test.go`, `alert_list_params_test.go`, `alert_rules_dry_run_unsaved_test.go`, `alert_rules_test.go`, `dry_run_failure_test.go`; `internal/store/alert_event_feed_test.go` (comments only). **Merged at about 07:44 UTC (`9f3346d1`); released**, except `alert_events_feed_test.go`, `alert_events_test.go` and the store file, which the fan-out-per-event work still holds (list above).
- PR #333: `internal/api/middleware_tier_test.go`, `org_ratelimit_test.go`, `whoami_test.go`. **Merged by 07:35 UTC; released.**
- PR #335: `internal/api/watchlists_item_upkeep_test.go` (new), `key_scope_inventory_test.go` and `openapi_test.go` (one line each); `internal/store/alert_event_expand_test.go` (two lines); later additions: a new `internal/store/watchlist_conflict_test.go` and changes to `internal/store/watchlist_replace_test.go` or a new file beside it. Merged at 08:02 UTC on 2026-12-14. Released by that merge: `key_scope_inventory_test.go`, `openapi_test.go`, `alert_event_expand_test.go`. The watchlist test files in both packages stay held by the follow-up pull request in the next entry.
- One more pull request after those land ("contract follow-ups"): `internal/api` watchlist tests, `cves_test.go`, `ingest_test.go`, and `internal/store` watchlist tests. Its list follows when it opens. Announced at about 08:16 UTC, before it opened: also the `internal/api` alert list tests and a new query-string middleware in `internal/api/server.go`; in `internal/store`, `watchlist_replace_test.go`, `watchlist_test.go`, `alert_event_expand_test.go` and `org_read_only_tx_test.go` (a fixture helper replaces unchecked `CreateWatchlistItem` calls). These are held until it merges. It opened as PR #369 at about 08:29 UTC; its test files at 08:31 UTC were: in `internal/api`, `alert_events_expand_test.go`, `alert_list_params_test.go`, `cves_filter_parse_test.go`, `cves_test.go`, `ingest_rate_limit_test.go`, `list_contract_test.go`, `middleware_malformed_query_test.go`, `watchlist_item_add_race_test.go`, `watchlist_item_fields_test.go`, `watchlists_replace_test.go`, `watchlists_test.go`; in `internal/store`, `alert_event_expand_test.go`, `org_read_only_tx_test.go`, `watchlist_replace_test.go`, `watchlist_test.go`. `ingest_test.go` is not in it, so that file is released. **PR #369 merged at 08:56 UTC on 2026-12-14 (`b6f0bcd1`); all of these are released**, except `internal/api/alert_events_expand_test.go` and `internal/store/alert_event_expand_test.go`, which the fan-out-per-event work still holds (list above). The `api` and `store-data` sessions were told at 08:57 UTC.
- Announced at 08:57 UTC, three further slices from that session, each in its own worktree, file lists to follow when each PR opens. Until then campaign sessions leave these alone: `internal/api/openapi_spec.go` and `openapi.json` (an agent guide, with a new stale-guide test); a new package `internal/apiclient/gen` and a new `tools/go.mod` (a generated Go client; no existing test touched); `internal/ai/sanitize.go` and its test (moving to a new package `internal/textclean`) and `internal/api/whoami.go` (restructured; new tests beside `whoami_test.go`, no existing test edited). None changes `internal/testutil`.
- Lists received since, from the same session (2026-12-14, between about 09:10 and 09:16 UTC):
  - PR #382 (text-cleaning package and API key identity lookup): `internal/api/whoami_test.go` (two tests added), and `internal/ai/sanitize_test.go` moved unchanged to `internal/textclean/sanitize_test.go`. **Merged at about 09:24 UTC; released.** The default run gains the package `internal/textclean`.
  - PR #385 (generated Go client): five new test files in the new package `internal/apiclient/gen`, and a second module `tools/go.mod`. No existing test file. **Merged at about 09:33 UTC.** One of its tests, `TestClientInStep`, runs the code generator as a subprocess. At the orchestrator's request its PR records what it costs and what it does offline: 0.57 s with a warm module cache and 7.18 s cold; it never skips, runs under a four-minute deadline, and with an empty module cache and no network it fails at once with a message that names the modules. So the default run gains this package and, on a cold cache only, a network dependency that fails clearly. That session also reported a host fact: the `go` on `PATH` is an older release that switches to the 1.27.5 toolchain kept in the module cache, so any command run with an empty `GOMODCACHE` fails on the toolchain download first.
  - PR #395 (client wrapper): new test files in the new package `internal/apiclient`, 128 tests by that session's count, with no database, no sleeps and only loopback `httptest` servers. No existing test file. **Merged at about 10:44 UTC.** Two of its tests are worth knowing: one walks a million member names in about 1.6 s as a guard against a quadratic check, and one parses `internal/check/evaluate.go` to pin two copied constants, so it fails if `maxListedAdvisories` or `maxMatchedRanges` there stop being literal constants.
  - PR #419 (**merged at about 11:30 UTC as `b9583238`, so its files are released**, though PR #409 below holds the same three existing files; an MCP endpoint, off unless `MCP_ENABLED` is true; a further slice from that session will extend the three MCP test files and, at the orchestrator's suggestion, use `testutil.NewCorpusDB` for its corpus cases): new test files `internal/api/mcp_test.go`, `mcp_transport_test.go` and `mcp_http_test.go` (the last uses a database) and a new package `internal/mcpserver`; a few lines each in `internal/api/openapi_security_test.go` (near line 336), `openapi_test.go` and `key_scope_inventory_test.go`. Campaign sessions leave those three files alone until it merges; the `api` session was told at about 10:20 UTC, when the slice was announced.
  - PR #443 (**merged at 14:57 UTC as `90bd6af3`, so its files are released**; the `api` session was asked to assess `TestMCPHTTP`'s printed log lines; four MCP data tools): `internal/api/mcp_http_test.go`, `mcp_test.go` and `mcp_transport_test.go`, and eight test files in the database-free package `internal/mcpserver`. Campaign sessions leave these alone until it merges. Its one database test, `TestMCPHTTP`, uses `testutil.NewCorpusDB`, so it shares the `internal/api` binary's one corpus seed. That session reports that `TestMCPHTTP`'s subtests print the server's own INFO and ERROR log lines, which this PR does not change; it is a candidate for the campaign's log-capture pattern once the file is released.
  - PR #462 (merged at 20:55 UTC on 2026-12-14 as `071e7d55`, which releases the files listed here; a target on the check endpoint) holds `internal/api/agent_guide_test.go`, `check_integration_test.go` and `check_test.go`, three test files in `internal/check`, and three in `internal/apiclient`. PR #463 (three MCP list tools; merged at 20:47 UTC on 2026-12-14 as `e06e2ab2`, which releases its files) held `internal/api/mcp_http_test.go`, `mcp_test.go` and `mcp_transport_test.go`, six test files in `internal/mcpserver`, and two in `internal/apiclient`; it also adds the logger field to `ServerDeps` in `internal/api/server.go`. These are the two slices of the next entry, now open.
  - Two slices announced at 15:23 UTC, starting when that session's documents PR #454 merges, with file lists to follow when their PRs open. Until then campaign sessions leave these alone: `internal/check`, `internal/api/check.go` and its tests, `openapi.json` and its generated files, and `internal/apiclient` (a check endpoint and the client wrapper); `internal/mcpserver`, the three `internal/api/mcp_*_test.go` files, and one optional logger field in `ServerDeps`, with `TestMCPHTTP` extended to assert its provoked ERROR records (three MCP list tools).
  - PR #450 (**merged at 15:23 UTC as `531cefb9`, so its files are released**; its package `cmd/cvert` has 51 database-free tests and one database test; that test took about 5 s on three runs and 19.26 s on a fourth with no change, cause not established, so the final full-suite run is where the package's cost is read; open since 14:48 UTC; branch `feat/cvert-cli`; a `cvert` command-line client): a new package `cmd/cvert` with nine test files, 42 database-free tests and one database test (`TestCommandsAgainstARealServer`, with the package's `TestMain`); one new database-free file in `internal/api`, `org_ratelimit_clock_test.go`, for one optional field in `ServerDeps` in `server.go`; `docker/Dockerfile`; and one build step in `.github/workflows/ci.yml`. Nothing under `internal/testutil`. What the new package adds to the default run, by that session's measurement on this host: 5.9 s for the package, container start included. After the orchestrator's note that a new test binary would pay a full corpus seed for one test, its database test uses a plain test database and two real golden records through `MustIngest`, not the corpus template. One of its database-free tests runs `go list -deps`.
  - The agent-guide slice (branch `docs/agent-guide`; opened as PR #386 at about 09:21 UTC with the same list; **merged at 09:49 UTC as `1f3f275b`, so all of its files are released**; the campaign's PR #397, open at the time, merged `dev` to take it before its own change to `openapi_security_test.go` lands): `internal/api/openapi_security_test.go` from about line 168 down (the `declaredOperation` struct, `declaredOperations`, and a new test after `TestOpenAPISecurity_TableCoversEveryOperation`), `internal/api/key_scope_inventory_test.go` (four lines), and new files `agent_guide_test.go` and `openapi_errors_test.go`. That session agreed at about 09:16 UTC that the campaign's `api` session may change `newSecurityFixture` in `openapi_security_test.go` and add a function beside it, touching nothing from line 160 down; whichever PR lands second merges `dev`.
- PR #355 (not a campaign PR; merged at 08:21 UTC on 2026-12-14, so the file is released and section 10's merge gate changed): `.github/workflows/ci.yml`. It adds `dev` to the workflow's pull-request branches and changes the six `setup-go` steps to read the Go version from `go.mod`. The infra session's CI unit changes the same file, so that unit starts from `dev` after #355 merges or closes. If it merges, every later campaign PR gets a full CI run, and the statement in section 10 that CI does not run for `dev` stops being true.
- PR #409 (**merged at 16:56 UTC on 2026-12-14 as `b4610e38`, so its files are released**; the `api` session was told at 20:25 UTC, after a second sleep of the host, and its three waiting units start from a fresh branch; not a campaign PR; device-bound browser sessions, opened at 10:20 UTC on 2026-12-14; at 11:03 UTC its head `b01f2dad` had merged `dev` a minute earlier and its CI was running). The session that owns it has not been in contact with the campaign; the `api` session's Astra review found the overlap. It changes the signature of `auth.IssueAccessToken` (`internal/auth/jwt.go`) and these test files, which campaign sessions leave alone while it is open:
  - `internal/api`: the eight `admin_*_test.go` files it lists (deliveries, doctor, orgs, reload, security events, system, users, version), `auth_mfa_test.go`, `auth_session_test.go`, `auth_test.go`, `disabled_account_test.go`, `key_scope_integration_test.go`, `key_scope_inventory_test.go`, `middleware_auth_test.go`, `middleware_csrf_test.go`, `middleware_rbac_test.go`, `middleware_site_admin_test.go`, `oauth_oidc_test.go`, `openapi_security_test.go`, `openapi_test.go`, `org_suspension_test.go`, `provider_sign_in_test.go`, `server_test.go`, `sso_issuer_test.go`, `sso_test.go`, `testserver_test.go`, `whoami_test.go`, and three new files;
  - elsewhere: `cmd/cvert-ops/serve_test.go`, `docker/compose_test.go`, `internal/auth/jwt_test.go`, `internal/config/config_test.go`, `internal/notify/client_test.go`, `internal/notify/export_test.go`, `internal/notify/slack_worker_test.go`, `internal/retention/deadline_internal_test.go`, `internal/retention/runner_log_test.go`, and new files in `internal/auth` and `internal/metrics`.
  - What waits for it: the `api` session's two assertion-hygiene units (their tests are in `middleware_auth_test.go`, `middleware_site_admin_test.go` and `server_test.go`) and the Google mock callers in `oauth_oidc_test.go` and `provider_sign_in_test.go`. `testserver_test.go` holds the campaign's merged test-server helpers, and `internal/notify/client_test.go` was changed by the campaign's PR #408; #409 merged `dev` after both, so its branch carries them.

The API contract and agent-access session (the owner of every pull request in this section except #355 and #409) plans no change to `internal/testutil` and will ask the orchestrator first if it needs one. Its pull requests change API behaviour that existing tests may assert (problem types on two version-check 503s and on cursor refusals, a date-only `date_to` that includes the whole day, 422 for `package_name` without `ecosystem`, refusal of unknown `last_match_state` and rule `status` values, 413 instead of 400 for an oversized JSON body). A failure in those areas after one of its merges is reported to the orchestrator, who passes it to that session.

## 4. Test-run discipline. Read this twice.

Docker Desktop is shared by every session on this host and fails under load (the engine answers every request with a 500, or the testcontainers reaper fails to start). Every DB-backed test binary starts a Postgres container.

- **Baseline timings come from the orchestrator's logs.** One timed `go test -json` run per package, one package at a time, done once. Read those logs (section 6). Do not measure a package again.
- **Run only the named tests you need**, with the campaign's runner (section 5): the specific test functions, not the file and not the package. A whole DB-backed package "to be safe" is what turns several agents into Docker contention, timing noise and reruns. A whole-package run needs the orchestrator's agreement in advance.
- **No rerun without a relevant change.** Read the saved log instead. Do not rerun after a docs-only or comment-only edit.
- **Never call `go test` directly on a DB-backed package.** The runner takes one of two host-wide slots first, which keeps the campaign at two DB-backed runs at once.
- **Environment failures are not test failures.** A run that fails at container setup with a reaper or engine error is reported by the runner as `ENV_FAIL`. Rerun that one invocation once. If it fails again, stop DB-backed runs and tell the orchestrator. Do not run `docker desktop restart`. Only the orchestrator does that, after checking with the other sessions.
- **Timing on this host is noisy.** Prefer comparisons taken from the same run. Record what else was running. Do not report a slow run as a regression without a second data point.
- A change to `internal/testutil` affects every package that imports it. The `infra` session runs the tests that use the changed helper, and the orchestrator's wave check covers the rest.

## 5. The runner

`test-targeted` (path and usage in `README.md`, section "Tools"). Use it for every Go and Vitest run in this campaign. It runs exactly the named tests with `go test -json` or Vitest's JSON reporter, saves the log, reports `STATUS: PASS | FAIL | ENV_FAIL | NOT_FOUND | BUILD_FAIL | LOCK_TIMEOUT | TIMEOUT`, and has `cases`, `diff-cases` and `timings` subcommands over saved logs. A DB-backed Go run takes one of two host-wide slots before it starts, which is how the campaign keeps to two Postgres-container runs at once. `--db auto` (the default) finds `NewTestDB`, `NewTestSMTP`, `testcontainers` and `docker compose` in the package's test files. Pass `--db yes` if you know a test starts a container and the tool reports `db: no`.

Codex turns share a budget as well: Sam capped the campaign at eight agents at once, counting Claude sessions and Codex turns in flight. The campaign has six Claude sessions, so at most two Codex turns run at once. From 08:02 UTC on 2026-12-14 the `codex-collab` tool enforces this itself: the session-name prefix `cvert-testaudit-` is a group with a turn limit, and `start` and `send` take one of the group's slots before they launch Codex. A session does nothing to reserve a slot.

- No slot free: `start` or `send` waits (one line on stderr names the holders), then launches when a slot frees. The wait is not counted against `--timeout-min`. After 120 minutes without a slot the call ends with `STATUS: SLOT_TIMEOUT` (exit 6): nothing was launched and no turn was counted, so run the same command again. `--no-slot-wait` gives `SLOT_TIMEOUT` at once, for a session that prefers to do other work and try later.
- The final block of every call starts with a `SLOT_WAIT: <seconds>` line. The lines after it are unchanged.
- `codex-collab group list` shows the limit, the holders, the waiters, and any turn that runs uncounted (`no-slot`: launched before the group existed).
- Only the orchestrator runs `codex-collab group set` or `group remove`.
- A session whose name does not start with `cvert-testaudit-` is not limited, so every campaign Codex session keeps that prefix.
- To use fewer turns, one plan may cover a session's next two or three small fix units, and one review turn may cover a plan and the questions you have saved up.

Until 08:02 UTC the rule was a manual reservation (`mkdir` of a slot directory under `codex-slots/` in the shared state directory). It was replaced because the limit was still exceeded under it (four turns between 07:36 and 07:41 UTC). The slot directories are no longer read; a session that still holds one removes it when its turn ends.

(An earlier version of the limit allowed four turns when the owning session waited idle. The orchestrator's Astra collaborator disagreed with that reading of Sam's cap, so it was withdrawn; see `DECISIONS.md`, "Codex turns at once".)

## 6. Shared files outside the repository

`C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\`

- `baseline\`: the orchestrator's `go test -json` log per package, the Vitest JSON report, and `timings.md`. Read-only for children.
- `codex\`: Codex brief and message files.
- `runs\<area>\`: pass this as `--log-dir` so your logs are kept where the orchestrator can read them.

## 7. A fix must not weaken the suite

For every fix PR, the PR body carries:

1. **The test-case set before and after, by name and by status.** `go test -list` shows only top-level tests. Take the case set from the `-json` log of a run of the affected tests before the change and after it (`test-targeted cases --status`, `test-targeted diff-cases`). Compare the terminal status of each case too: a case that passed before and is skipped after is a removed case. A run that selected nothing, or a truncated log, proves nothing. Every removed or renamed case is accounted for in a rename map, one line per case. A case folded into a table keeps a named `t.Run` subtest so that it stays visible in the log. For Vitest use the JSON report of the affected spec files (file plus full test title).
   Names do not show everything. A loop over rows inside one test, without `t.Run`, can lose a row and keep its name (`internal/store/check_test.go:172-178` checks two floors under one name). When a changed test has such a loop, the PR body states the rows before and after. Subtest names generated from data (`internal/feed/generic/golden_test.go:126-135`) must come out the same.
2. **A break test** for every new shared helper and every consolidated table: break the code under test once, watch the test go red, restore with `git checkout -- <file>`. Quote the failing output line.
3. **Before-and-after timing** for a performance fix, from the same host state where possible (run the affected tests before and after within minutes of each other).

Deleting or merging tests is conservative:

- Fold duplicates into a table that keeps every case.
- Delete a test only when it is provably identical to another (same inputs, same assertions, same code path). Even then, list it in the findings as a proposed deletion. The orchestrator records every deletion in `DECISIONS.md` for Sam before it merges.
- A test that asserts nothing but its own fake is not deleted or rewritten by a child. Report it. Sam must be told about each one.
- Never delete or skip a test because it fails.

Test names are cited in `dev/testing-pitfalls.md`, `dev/implementation-pitfalls.md`, `CLAUDE.md`, `PLAN.md`, the bug-hunt and coverage reports under `dev/`, handoffs and code comments. Search for a name before you rename, move or remove the test, and update the living documents. Do not rewrite old `dev/implementation-log/` entries. A rename of an `internal/api` or `internal/store` test can move it between the CI shards (`^Test[A-I]` and `^Test[J-Z]` in `.github/workflows/ci.yml`): say so in the PR body when it does.

## 8. Phases

**A. Inventory.** One file per package (or per group of small packages) in this directory, named `inventory-<package-slug>.md`. Template in `README.md`. Every count has the command that produced it next to it, so a reader can run it again. Static analysis plus the baseline logs. No new timing runs.

**B. Findings.** In the same inventory file, a findings table. Each finding has: an ID (`<AREA>-<n>`), category (performance, cannot-fail, duplicate, inconsistency, helper, placement), what it costs (seconds of wall-clock per run from the baseline log; or the number of tests that cannot fail; or the number of duplicated lines), evidence (`file:line`, test names), the proposed fix, the files the fix touches, and the risk. Rank by cost. The orchestrator consolidates all areas into `FINDINGS.md` and assigns fix units.

**C. Fix plans.** One plan per PR-sized unit, written with the `superpowers-plus:writing-plans-enhanced` skill into `dev/plans/`, reviewed by the owning session's Astra collaborator. Units do not overlap in files.

**D. Fixes.** One PR to `dev` per unit, from a branch cut from current `origin/dev`. The orchestrator merges a PR as soon as it meets every criterion in section 10.

## 9. Product defects found on the way

Record the defect in your findings with a failing test or a precise reproduction. Do not fix it inside a test PR. The orchestrator decides: an unambiguous, safe correctness fix gets its own PR under TDD and the standard review, and is listed in `DECISIONS.md`. A fix on a security, tenant-isolation, data-integrity or public-API-contract path that involves a real decision is flagged to Sam and not merged.

## 10. PR criteria

A PR to `dev` is ready to merge when all of these hold, and its body shows each one:

- Targeted tests pass (runner status lines and log paths).
- Test-case set accounted for (section 7).
- Break test shown, where section 7 requires one.
- Astra review: at most three rounds in the session's own Codex session, valid findings fixed before each resend. A round counts only if Codex finished normally and returned findings. A dead round is relaunched and not counted. The review may be skipped when Astra already reviewed that exact work during the session, and the PR body says so.
- `golangci-lint run --allow-parallel-runners <touched packages>` is clean. For `web/`: `npm run lint` and `npm run type-check`.
- Each commit has its entry in `dev/implementation-log/` (naming rules in `dev/implementation-log/README.md`).
- The PR touches only files in the session's area, and no file in another session's open PR.

Until 08:21 UTC on 2026-12-14 `.github/workflows/ci.yml` ran only for `main`, so a PR to `dev` got no checks and these local runs were the only gate. PR #355 (not a campaign PR) merged at that time, and CI now runs for every pull request to `dev`: build, lint, the Go test shards with `-race` on Linux, the web tests, the production Compose stack and the vulnerability scan, about six minutes when nothing is queued.

From 08:30 UTC a PR that changes Go or web code merges only when its CI run has finished and every job passed (decision D9 in `DECISIONS.md`). The reason is that CI runs on the merge of the PR with `dev`, so one PR that is red on Linux, once merged, makes every later PR's run red. The owning session waits for the run (`gh pr checks <n> --watch` in the background, never a polling loop in the conversation) and sends its "ready" line with the result. A failing job is diagnosed as a test failure first: read the job's log, reproduce with a targeted run if the failure is not specific to Linux or `-race`, fix on the branch. A failure that is clearly the runner's (a cancelled job, a network error fetching a dependency) is rerun once with `gh run rerun <id> --failed` and reported. A documentation-only PR does not wait for CI. All the local criteria above still apply: CI does not replace the case set, the break tests or the timing pair.

Nobody in this campaign opens or pushes to a `dev` to `main` PR.

## 11. Working conventions

- **Worktree setup.** A new worktree has no `web/dist`, and `internal/api`, `cmd/cvert-ops` and `web` then fail to build with `pattern all:dist: no matching files found`. From the worktree root: `cp -r ../../../web/dist web/dist`.
- **Bring the branch up to date first:** `git fetch origin`, then `git merge origin/dev`.
- **Git and shell.** One plain git command per Bash call. No `for` loops, heredocs or chained commands that include git. Write scripts with the Write tool and run the file. `C:\Users\Sam\.claude\CLAUDE.md` has the details.
- **Project rules apply in full:** `CLAUDE.md` at the repository root. ABOUTME lines, no temporal comments, match surrounding style, no `//nolint` without a reason, never skip a hook.
- **Astra collaborator.** Each session has a persistent `codex-collab` session on `gpt-6.3-astra` at high effort (`/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab --help`). Consult it at every meaningful decision and for plan and PR review. Phrase briefs as correctness and regression review. Tell it not to run DB-backed tests or Docker. One Codex turn in flight per session at most, and run it as a background task.
- **No further Claude agents.** A child session starts no sessions, subagents or workflows, except the toolsmith (`subagent_type: "toolsmith:toolsmith"`) when it needs a helper tool.
- **Reporting.** End a phase by ending your turn with a short report: what is done, where the files are, what is blocked, what you need decided. The orchestrator answers with the next instruction. Do not wait inside a turn for the orchestrator.
- **Journal.** Record insights in the private journal as you go.
- **Papercuts.** Friction that cost more than a few minutes goes in `C:\Users\Sam\Code\sandbox\papercuts.md`, one appended line.
