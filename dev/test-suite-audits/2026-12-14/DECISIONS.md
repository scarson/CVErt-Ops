# Test-suite audit, 2026-12-14: decision log

Decisions made during the audit of the default test run (`go test ./...` and the Vitest suite), its fix plans and its fix PRs. The orchestrator session and its Astra collaborator (`codex-collab` session `cvert-testaudit-orch`, `gpt-6.3-astra`, high effort) made them together unless an entry says otherwise. Format precedent: `docs/perf-audits/DECISIONS.md` (the production-code performance audit's decision log). Each entry gives the decision, the alternatives, the reason, and what Sam needs to rule on it.

Campaign rules: `CAMPAIGN.md` in this directory. Findings: `FINDINGS.md`.

## Flagged for Sam

Items that the orchestrator and Astra could not agree on, proposed test deletions, tests that assert only their own fake, and product-defect fixes merged for later review. Newest first.

> **Standing instruction (Sam, 2026-12-14, about 07:20 UTC).** "I'm heading to bed so do not block on asking me things - collaborate with your collaborators and make sensible decisions and record them for later review." From this point the orchestrator decides the open items below with Astra and marks each "decided by the orchestrator, for Sam's review". Items that the brief reserves for Sam whatever happens stay open: a product-defect fix on a security, tenant-isolation, data-integrity or API-contract path that involves a real trade-off, and anything the orchestrator and Astra cannot agree on.

### Security defect: account lockout never engages for a stored email with capital letters (2026-12-14, fixed in PR #536)

**Fixed in PR #536**, with option 2 below. Migration 000075 replaces `users_email_uq` with a unique index on `lower(email)`, the lookup and lockout queries compare `lower()` of both sides, and the lockout manager passes the address as typed. The stored address keeps its case. If two accounts already share an address, the migration stops without changing either, and `docs/deployment/upgrading.md` says how to continue. `TestLogin_LockoutIgnoresEmailCase` covers the sequence under "Evidence" through the login route.

**Found by** the `api` session at about 10:43 UTC while rewriting the three lockout tests on the real store. The orchestrator confirmed it by reading the code. The campaign did not fix it: the brief reserves for you a defect on a security path whose fix involves a real decision.

**What happens.**
- Registration stores the email as typed (`registerInput`, `internal/api/auth.go:102`).
- Login finds the user by exact match (`GetUserByEmail`, `internal/store/queries/auth.sql:12-13`, `WHERE email = $1`) and passes the typed email to the lockout manager.
- The lockout manager lowercases the email before every call (`internal/api/lockout.go:47,96,109`), and `RecordLoginFailure` updates `WHERE email = @email` (`auth.sql:89-98`). `users.email` is case-sensitive text (`migrations/000005_create_users.up.sql:7`).
- So for a stored address with a capital letter the update matches no row, the resulting "no rows" error is ignored as "unknown user", and the check also finds no state.

**Evidence** (a probe the session did not commit; logs `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/*api-u11-probe-mixedcase*.jsonl`). Six wrong passwords each, on one server: `lower.case@example.com` ended with a stored `failed_login_count` of 5, `locked_at` set, and a 429. `Mixed.Case@Example.com` ended with a count of 0 and no lock; its 429 came from the in-memory login rate limiter once enough attempts had been sent, and in a shorter probe the right password then answered 200.

**Effect.** An account whose stored email has a capital letter has no persistent lockout: nothing that survives a restart or spans instances. Only the in-memory rate limiter protects it.

**Options, each of which changes behaviour users can see:**
1. Lowercase the email wherever it is stored (registration, admin and SCIM creation, email change), with a migration for existing rows. It has to decide what happens to two existing accounts that differ only by case.
2. A case-insensitive column or index (`citext`, or a unique index on `lower(email)`), with the lookups changed to match.
3. The lockout manager stops lowercasing and matches as login does. Smallest change; it keeps emails case-sensitive everywhere, which is the root of the problem.

**Related, read from the code and not run:** two accounts that differ only by case can both register. `users_email_uq` is a plain unique index on a text column (`migrations/000005_create_users.up.sql:18`, unchanged by any later migration), and registration's existence check is the exact-match `GetUserByEmail` (`internal/api/auth.go:143-149`). Options 1 and 2 therefore have to say what happens to such pairs if any exist.

**What the campaign did:** PR #416 (merged 10:58 UTC) runs the three lockout tests against the real store under their old names. The rewritten `TestDBLockout_CaseInsensitive` stores a lowercase address, as the manager assumes, and its comment and the PR say that a stored mixed-case address is not covered. No test was added that asserts the defective behaviour.

### Security defect: a 500 response carries the internal error text, and a null byte in a CVE ID causes one (2026-12-14, fixed in PR #482 on Sam's ruling)

**Fixed in PR #482** (merged at 21:32 UTC on 2026-12-14 as `27ad21d3`). A response transformer removes `errors[]` from every huma problem with status 500 or above and writes one ERROR record with the request ID; it logs each entry's message and location, never its value. A middleware on the API router answers 400 when the decoded path, or any query key or value, holds a null byte. What the session established on the way: a handler's plain error was logged nowhere before (55 such returns in seven files, by text search), so the response had been the only place the text appeared; a second route had the defect (`GET /api/v1/cves?q=log4j%00x` answered 500); no route sends error detail in a 5xx on purpose. Astra's review answered two coverage questions with no findings: a path value is decoded exactly once, so no handler receives a null byte the check does not see, and no current operation writes a 5xx that bypasses the transformer (streaming and raw-byte bodies would, and none is used for an error). The untyped-400 row of `docs/agents.md` lists the new cause. Checked by the orchestrator: the production diff, the red, green and break logs, and green CI on the head commit. Not covered: a null byte inside a JSON body, which was out of scope and was not seen to reach the database.

**Sam's ruling (in chat, between 20:54 and 20:57 UTC on 2026-12-14):** fix it as recommended below: strip `errors[]` from every 5xx response, log the dropped text with the request ID in the same change, and refuse a null byte in any path or query parameter with 400. Assigned to the `alert-notify` session as a separate product PR under TDD, with the project's security review and an Astra review before it opens. A null byte inside a JSON body is not in scope. The `api` session strengthens `TestNullByte_CVEEndpoint` after that PR merges.

**Found by** the `api` session between 20:50 and 20:53 UTC, while strengthening `TestNullByte_CVEEndpoint` (run `api-u6b-cve-green`, base `07292c55`). The orchestrator confirmed the mechanism by reading `dev`; it did not rerun the request.

**What was seen.** `GET /api/v1/cves/CVE-2021-44228%00injected`, authenticated, on a database that holds CVE-2021-44228, answers:

```
500 {"title":"Internal Server Error","status":500,"detail":"unexpected error occurred",
     "errors":[{"message":"get cve detail: ERROR: invalid byte sequence for encoding \"UTF8\": 0x00 (SQLSTATE 22021)"}]}
```

**Two defects.**

1. **Internal error text in 500 bodies, on any route.** A handler that returns a plain Go error (for example `fmt.Errorf("get cve detail: %w", err)` in `getCVEHandler`, `internal/api/cves.go`) gets a 500 from huma whose `errors[]` holds that error's text. The API's wrapper of huma's error constructor, `problemWithoutValues` (`internal/api/openapi_spec.go:59`), removes only `errors[].value`. About 33 handler returns in `internal/api` wrap an error this way, by a search for `return nil, fmt.Errorf(`; bare `return nil, err` returns were not counted. Database error text can name tables, columns and constraints. Only this one route was observed doing it.
2. **A null byte in the CVE ID reaches PostgreSQL.** The handler passes the path value to the store unchecked, PostgreSQL refuses `\x00` in text, and the refusal becomes the 500. Other routes with a text path or query parameter may do the same; none was checked.

**Why it is not fixed here.** The campaign changes tests. Both fixes are small, but each has a choice that is yours under the brief's rule for defects on a public API path:

- For 1: drop `errors[]` from every 5xx response in the existing wrapper. The choice is where the dropped text goes. The orchestrator did not find where a handler's plain error is logged, so removing it from the response may remove the only place it appears. Recommended: strip it from the response and log it with the request ID in the same change.
- For 2: the status for a malformed CVE ID (404 as for an unknown ID, or 400/422), and whether the check is a format check on the CVE ID or a general refusal of null bytes in parameters. Recommended: refuse a null byte in any path or query parameter with 400 in one middleware, since it is never valid input.

**What the campaign did.** Nothing changed: `TestNullByte_CVEEndpoint` stays as it is on `dev` (it accepts any status but 200, on a server without a database), and its stronger version waits for the fix. No test asserts the defective behaviour.

### Proposed deletion: `TestNullByte_CVEEndpoint`, superseded by the fix's own test (2026-12-14, done on Sam's approval)

**Done.** Sam approved the deletion on 2026-12-28. The stricter test is now `TestUnstorableTextRefusal_CVERoutes` in `internal/api/middleware_unstorable_text_test.go`: PR #621 renamed it and added invalid UTF-8. It keeps every check listed below. The rest of this entry is as written before the deletion.

**What.** `TestNullByte_CVEEndpoint` (`internal/api/smoke_test.go`) sends `/api/v1/cves/CVE-2024-1234%00injected` to a server without a database and fails only if the answer is 200. The plan was to strengthen it once the fix merged. The `api` session checked first and found that would duplicate a test: PR #482 added `TestNullByteRefusal_CVERoutes` (`internal/api/middleware_null_byte_test.go:78-125`), which runs on a database that stores the CVE, has an authenticated positive control that answers 200, sends the same kind of `%00` request to the same route, requires the exact 400 problem, and also covers a null byte in a query key and a query value.

**Decided by the orchestrator:** the old test is not strengthened, and it is not removed. It stays as it is on `dev`.

**For you.** The old test now adds nothing the new one does not assert more strictly, but the two are not identical, so under the brief its removal is yours to decide. Options: delete it; fold it into the new test's file as one more case; or leave it. The orchestrator recommends deleting it, because a test that accepts every status but 200 reads as coverage and is not.

### From PR #574, merged 2026-12-25: one proposed deletion and two production changes (open, needs Sam)

PR #574 ("Alert and notification tests", from a cloud session its body names "Token budget orchestration") merged to `dev` at 08:45 UTC on 2026-12-25 as `d17006cb`, from Sam's GitHub account. It was not a campaign pull request and the campaign did not review it before it merged; the items below are from the `alert-notify` session's reading of it on `dev`.

- **Proposed deletion, not done:** the pull request's body proposes deleting `TestEvaluatorActivation_KeysetPagination` (1,005 CVEs) because `TestEvaluateActivation_WritesEachPageOnce` (2,005 CVEs) covers nearly the same thing. The test is still there. The campaign's rule applies: a test is deleted only when it is provably identical to another, and any other deletion is Sam's. "Nearly the same" is not identical, so it stays until Sam says.
- **Production change 1:** `RecordAlertEvent` (`internal/store/alert_rule.go`) returns `ErrFireWithoutPayload` and records nothing when an unsuspended org's match has no payload. Before, it stored an event that could never be delivered. The one production caller (`internal/alert/evaluator.go:697`) passes the payload its own query built.
- **Production change 2:** `internal/notify/worker.go` logs a delivery whose channel was deleted at Info instead of Error. The delivery still fails as before, and a failed channel lookup is still an error.
- **Three tests got slower**, by the pull request's own numbers, because they now seed through the merge pipeline: 2,005 CVEs from 4 to 10 s up to 13 to 17 s; 1,050 from 3 to 5 s up to 11 to 23 s; 1,005 from about 1 s up to 10 s. The `internal/alert` package as a whole got faster, 128 to 196 s down to 68 to 75 s.

The campaign is reproducing the case comparison by name for the three packages and three break runs on `dev` (assigned to the `alert-notify` session at 08:48 UTC on 2026-12-25); the result goes in `review-pr-574-alert-and-notify-tests.md` in this directory.

### Store, merge and feeds area finished: five items wait on Sam (2026-12-25, items 1, 2 and 5 done, items 3 and 4 need Sam)

**Done on Sam's approval of 2026-12-28:** items 1, 2 and 5, each as recommended. The two EPSS tests are `TestApply_InvalidGzipFails` and `TestApply_WarnsWhenModelVersionChanges`. The five methods are deleted with the queries only they used. `CLAUDE.md`, `AGENTS.md` and `dev/testing-pitfalls.md` section 9 allow `SeedTestCVE` for a test that needs only a minimal row; whether each existing caller meets that was not checked. Items 3 and 4 are open.

The `store-data` session closed its last findings with PR #595 and checked this list against dev `13fa6020`; Astra fact-checked it. The full text, with the 33 method names of item 3, is in `dev/implementation-log/2026-12-25T0935Z-store-merge-last-findings.md`. Nothing else waits on these.

1. **Three EPSS tests that always skip** (`internal/feed/epss/apply_integration_test.go`). Two of the cases they stand for have no real test: the error for a file that is not valid gzip, and the warning when the model version changes. Write those two and delete the stubs (recommended), or only delete the stubs.
2. **Five public store methods that nothing calls:** `AdminUpdateOrgTier`, `AdminSuspendOrg`, `AdminUnsuspendOrg`, `GetSCIMGroupByDisplayName`, `ListCVEs`. Delete (recommended) or keep.
3. **33 public store methods that only tests or test helpers call** (new on 2026-12-25). Production reaches most of the same SQL another way, for example `CreateWatchlistWithinLimit` and never `CreateWatchlist`, so their tests cover the shared SQL and not the transaction production runs it in. For each: point its tests at the method production uses and delete it, or keep it as a test entry point. No recommendation without reading each one.
4. **24 public store methods with no direct test in `internal/store`**, 19 of them with no direct test anywhere, against `dev/testing-pitfalls.md` section 7. Write the tests (recommended, starting with methods whose SQL enforces a rule, such as `SetAlertRuleStatusIf`), or relax the rule.
5. **`testutil.SeedTestCVE`** inserts CVEs with raw SQL and is called 125 times under `internal`. This is the entry "A documented rule and 175 call sites disagree" below, with today's count. Allow it for tests that need only a minimal row (recommended; tests that read the search index would still have to move), or migrate every caller.

Items 2 and 3 come from a compiler check: in a scratch copy of dev every public `*Store` method was renamed and only those needed to build `cmd/cvert-ops` and `cmd/cvert` were restored. A use through reflection would not show.

### Part of the campaign cannot finish until the fan-out change merges (2026-12-14, for Sam's information)

**What holds what.** The fan-out-per-event implementation (session "Implement alert fan-out recorded on the event", branch `claude/alert-fanout-impl-7f13e9`, plan `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`) started at about 07:52 UTC. Its session said its PR is "many hours away, not tonight", and that you decide when it merges. Its file list (`CAMPAIGN.md` section 3) covers the large test files of `internal/alert` and `internal/notify`, nine test files in `internal/store`, and `internal/alert/evaluator.go`.

**Campaign work that therefore waits past tonight:** the evaluator test seeding through the merge pipeline and the `t.Parallel` additions in `internal/alert` (up to about 20 s, and 62 raw-SQL fixture sites), the `internal/notify` client, receiver and log-capture units, the long-pole fixture in `internal/store`'s activation test, and the store tests in held files.

**What was arranged so that less waits.** That session agreed that the three-test SMTP dial-timeout change in `internal/notify` (about 14 s) lands now, ahead of its later task that rewrites nearby tests. It was asked whether the candidate-cap change you approved (114 s) may land between two of its tasks. Its answer (about 07:55 UTC): yes if the change is on `dev` before its third task starts, expected one to two hours later, because that task adds a function in `internal/alert/evaluator.go` that calls the same query functions; after that point the change would conflict and must wait for the whole PR. The cap change was therefore moved to the front of the alert session's queue, with every acceptance criterion unchanged. The orchestrator merges it only after that session confirms its third task has not started. If the window is missed, the change waits and only a rebase is lost.

**The window was missed (08:16 UTC).** That session's first two tasks went much faster than its estimate: its third task started at about 08:16 UTC, twenty minutes after the answer above, not one to two hours. The alert session had not started the cap change: it reported at about 07:55 UTC that its next unit was the worker tests, the orchestrator's correction was queued behind that session's running turn, and it was read only after the worker PR (#359) was open. No code was written, so nothing is lost but the saving for tonight: the four candidate-cap tests keep their 114 s until the fan-out PR merges. The cap change is then built on top of that PR, with every acceptance criterion unchanged. The alert session writes its plan and has it reviewed in the meantime. The cause on the orchestrator's side is recorded in `docs/design/test-suite-audit-method.md`, section 8: a message to a session in the middle of a turn is not read until the turn ends.

**For you.** When the fan-out PR merges, the held units can be assigned from `FINDINGS.md` section 6. The child sessions keep their context for that; if they are gone, the inventories and this log are enough to restart each unit.

### Codex turns at once: the orchestrator and Astra disagree on how to count your cap (2026-12-14, open, needs Sam)

**Your rule.** "Keep this campaign to at most eight concurrent agents (Claude sessions plus Codex turns in flight)."

**The disagreement.** The campaign has six Claude sessions. The orchestrator read "in flight" as applying to both, so a session that only waits for its own Codex turn would not count, and allowed four Codex turns at once (decision D7) because the review queue had become the bottleneck. Astra's reading: an idle Claude session is still a Claude session, six plus four is ten, and only you can authorise the other reading. It also found a mechanical fault: checking `codex-collab list` and then starting a turn is not atomic, so several sessions can take the same free slot.

**What is in force.** Astra's reading, because it is the one that cannot exceed what you wrote: two Codex turns at once, reserved atomically (`CAMPAIGN.md` section 5). D7 was in force for about ten minutes, during which four campaign Codex turns ran at once while three Claude sessions were working. To use fewer turns, one plan may cover two or three small fix units.

**Enforcement (from 08:02 UTC).** The manual reservation did not hold either: Astra's third review found four campaign turns running between 07:36 and 07:41 UTC under it. The orchestrator had the `codex-collab` tool changed so that the tool applies the limit: sessions whose name starts with `cvert-testaudit-` form a group of at most two turns, and `start` and `send` wait for a slot before launching Codex. No session reserves anything by hand. The change was tested with a stub in place of Codex (three launchers under a limit of two, a killed holder, a timed-out wait); no real Codex turn had run through it when it was switched on. If you approve four turns, the change is one command: `codex-collab group set --prefix cvert-testaudit- --max-turns 4`.

**Cost.** Each fix unit needs a plan review and up to three PR review rounds, so two slots limit how many PRs can land overnight.

**Needed from Sam.** Whether a session that is only waiting on its own Codex turn counts toward the eight. If it does not, the limit goes to four turns with the same atomic reservation.

### Product behaviour noticed while fixing tests (2026-12-14, the two defects fixed outside the campaign)

None is changed by the campaign and nothing waits on them. Each was found by a session making a nearby test able to fail.

- **Mail carries no To header.** Fixed in PR #546, merged on 2026-12-22: one recipient goes in To, and several stay in Bcc with `To: undisclosed-recipients:;`. As found: `EmailSend` (`internal/notify/email.go:24-41`) adds every recipient as Bcc and sets no To, so verification, password-reset and notification mail arrive with no visible recipient. Found by the `api` session's Astra plan review when a test was asked to assert the To header. For mail to one person this is unusual, and some filters score a missing To header as a spam signal. Options: keep it (it hides recipients from each other when a channel has several), or set To for single-recipient mail.
- **The API key "last used" update is not waited for, and its error is discarded.** Fixed in PR #542, merged on 2026-12-22: a failed update is logged, and shutdown waits for one in flight. As found: `internal/api/middleware_auth.go:153-157` runs `UpdateAPIKeyLastUsed` in a goroutine with `_ =`. A failed update is never logged, and shutdown does not wait for one in flight. Found by the `infra` session's Astra plan review. The campaign only adds a test that asserts the update happens. Options: leave it as best effort, or log the error and track the goroutine with the server's shutdown.
- **The subject sanitiser is a second layer, not the only one.** With the CR and LF stripping in `EmailSend` removed, the mail library still encodes the line break, so no header is injected (shown in PR #393's break run). No action proposed; the test now pins the subject value that only the sanitiser produces.
- **A new test in the default run downloads modules on a cold cache.** `TestClientInStep` in `internal/apiclient/gen` (PR #385, the agent-access work) runs the code generator: 0.57 s warm, 7.18 s cold, and a clear failure when offline with an empty module cache. Recorded so the default run's one network dependency is known.

### Small items from the store and feed inventories (2026-12-14, the logger on `worker.Pool` needs Sam)

The first two are done ("Store, merge and feeds area finished" above). Nothing waits on the rest.

- **Three tests that always skip.** `internal/feed/epss/apply_integration_test.go` holds three stubs that call `t.Skip` unconditionally, named for the invalid-gzip and model-version-change branches (`inventory-internal-feed.md`, finding SD-55). Options: write the real tests and remove the stubs, or delete the stubs. A deletion is yours to approve; recommended: real tests.
- **Five public store methods with no production caller** (`inventory-internal-store.md`, section 6 table, finding SD-8). Delete them or test them; deleting is a production change.
- **A logger on `worker.Pool`** (row 4 of the production-changes table below).
- **A logger on the API `Server`** (added 2026-12-14, about 15:05 UTC). `TestMCPHTTP` provokes six ERROR records on purpose and asserts their status and problem type, not the records. They come from package-level `slog.ErrorContext` calls in `internal/api/mcp.go:214` and `:227`, and the MCP access log goes through `mcpserver.Deployment.Logger`, which `newMCPEndpoint` never sets. Asserting the records while the subtests stay parallel needs a logger the test can supply, for example one on `Server` from `ServerDeps` that defaults to `slog.Default()`. That is a production change, so the campaign did not make it. The test-only route makes the test serial, at 3 to 18 s of package time by the `api` session's estimate, and was declined. The session that owns the MCP work answered at about 15:10 UTC that it takes this into its next MCP slice: an optional logger in `ServerDeps` that defaults to `slog.Default()`, used for the two error records and passed as `mcpserver.Deployment.Logger`, with `TestMCPHTTP` supplying a capturing logger and asserting the six records while its subtests stay parallel. So this item is with that session, as product work under its own review, and it will say if you overrule the change.

### Golden feed tests without the real rate-limit wait (2026-12-14, decided by the orchestrator, for Sam's review)

**What was found.** The golden tests of `internal/feed/redhat` and `internal/feed/msrc` spend 5.0 s and 4.0 s waiting on the adapters' production rate limiters (500 ms and 1 s per request), which is nearly all of each package's time (`inventory-internal-feed.md`, findings SD-50 and SD-51). The `store-data` session proposed giving those tests an adapter with an unlimited limiter through a package-internal `export_test.go`, and left it for you because your brief protects the golden tests.

**Decision.** Approved, with a condition. Your rule is that golden tests are never deleted or skipped and their captured fixtures are never hand-edited; this change does neither, and no assertion changes. What it does remove is incidental: today the golden tests also happen to run with the production limiter. So the PR adds, per adapter, a unit test that pins the interval and burst of the limiter that `New` builds, which keeps that check on purpose instead of by accident. No production file changes.

**Alternative.** Leave the waits: 9 s per run, for coverage nobody chose.

### A documented rule and 175 call sites disagree: raw-SQL CVE rows in tests (2026-12-14, ruled: amend the rule)

**Ruling (Sam, 2026-12-28):** option (a) below, for `SeedTestCVE`. The amended rule is in `CLAUDE.md`, "Test data seeding".

**The rule.** `CLAUDE.md`, "Test data seeding": "Do NOT seed CVE test data with raw SQL inserts", because a raw insert skips `material_hash`, the child tables and the search index (`dev/testing-pitfalls.md` section 7).

**What exists.** 175 calls insert CVE rows with raw SQL: 125 calls to `testutil.SeedTestCVE` (`internal/testutil/seed.go:31`), a shared helper that itself does a raw insert, and 50 calls to `internal/alert`'s own `insertCVE` helpers. Evidence: `inventory-internal-testutil.md`, finding INFRA-9; `inventory-internal-alert.md`, finding AN-5.

**The choice.** (a) Amend the rule to allow `SeedTestCVE` where a test needs a minimal row and reads no child table, hash or search row; or (b) keep the rule and migrate the callers to hand-built patches through `merge.Ingest`, which is a large change across many packages and slower per row.

**What the campaign does meanwhile.** It converts the `internal/alert` evaluator tests (finding AN-5), because those tests exercise code that will read child tables and the made-up hashes are a known gap. It does not touch the 125 `SeedTestCVE` callers.

**Needed from Sam.** (a) or (b) for `SeedTestCVE`.

### Production changes: Astra's answer and what was decided (2026-12-14, for Sam's review)

You wrote "If your codex collaborator agrees, I approve those two." Astra's answer (orchestrator's Codex session `cvert-testaudit-orch`, turn 2; reply at `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-orch/turn-002.reply.md`), after reading the production code:

| # | Change | Astra | Outcome |
|---|---|---|---|
| 1 | Candidate cap in `internal/alert` as a private `Evaluator` field with a test-only setter | Agrees, with conditions | **Approved under your condition.** Starts when the fan-out-per-event work has merged. The conditions below are acceptance criteria of the PR |
| 2 | `automemlimit` import in a Linux-only file | Agrees. The library's non-Linux build always returns "cgroups not supported", and the deployment image is Linux | **Approved under your condition.** Assigned |
| 3 | Logger on `notify.Dispatcher` | No production change: capture the fallback warning where a test means to trigger it, seed a real CVE where it does not | Decided by the orchestrator: no production change |
| 4 | Logger on `worker.Pool` | Recommends a private field set from `slog.Default()` in `New`, replaced directly by same-package tests, no exported setter; "subject to Sam's authorization" | **Left for you, not started.** It buys quiet test output only (70 lines) and nothing waits on it |
| 5 | Logger on `secure.EventWriter` | No production change: capture the default log in the writer tests | Decided by the orchestrator: no production change |
| 6 | Exported dry-run timeout setter in `internal/alert` | Keep the 10-second API test: it proves both routes enforce the production duration, and a setter would lose that | Decided by the orchestrator: no change, the 10.2 s serial test stays |

**Astra's conditions for the cap change**, all adopted:

- `candidateCap = 5000` stays as the production default constant; `New` sets the field and the chunk size from it. A constructor test asserts both equal the literal 5,000 and that the activation page (1,000) fits under the cap.
- The effective cap is passed explicitly to the package-level query functions (`candidateQuery`, `candidateSelect`, `runCandidateQuery`), for the ordinary and the look-back queries. The overflow warning also reports the cap (`evaluator.go:831-834`).
- The `keptingest` measurement tests call `candidateQuery` and name `candidateCap` (`kept_ingest_measure_test.go:391,458,615,814`). They are out of the campaign's scope and are not run, but they must still compile: the PR builds them with the tag (`go vet -tags keptingest ./internal/alert`), which runs nothing.
- The setter rejects non-positive values and sets cap and chunk size together. Activation discards the partial flag, so a small cap must never reach an activation test.
- A test asserts the SQL limit the query builder produces, because a hard-coded `LIMIT 5001` would survive every small-fixture overflow test.
- The small-cap tests keep what the 5,000-row tests prove: exactly at the cap succeeds; over it returns partial with no matches and the count at cap plus one and one metric increment; batch and EPSS runs cover one full chunk plus a remainder with every CVE firing once. The chunking loop and the SQL limit are each broken once to show a test fails.
- Tests that cross the 1,000-row page keep doing so; three rows no longer do. The 5,000-ID parameter-limit test in `internal/alert/dsl/sets_test.go:506-515` is unchanged.
- The API schema text that states 5,000 (`internal/api/alert_rules.go:840,851`) is unchanged.

### Three tests that assert only their own fake (2026-12-14, decided by the orchestrator, for Sam's review)

The project `CLAUDE.md` requires that you be warned about tests of mocked behaviour. The `internal/api` inventory found three: `TestDBLockout_CaseInsensitive`, `TestDBLockout_DifferentEmails` and `TestDBLockout_AdminUnlockWorks` (`internal/api/lockout_test.go:158-224`).

**Why they prove nothing.** They run the real lockout manager against `mockLockoutStore` (`lockout_test.go:15-58`), which keeps one counter for every email, where the real queries count per email (`internal/store/queries/auth.sql:89-106`). With email normalisation removed the account still locks. "Different emails" never uses a second email. "Admin unlock" resets the fake's fields by hand and never calls the real unlock. The store methods the fake stands in for (`RecordLoginFailure`, `RecordLoginSuccess`, `GetLoginLockoutState`) have no direct test in `internal/store`; the real path is covered end to end by `TestLogin_AccountLockout` and the MFA lockout tests.

**Not changed.** Options: (a) run the three cases against the real store on a test database, keeping the names; (b) make the fake count per email, which still tests a fake; (c) delete them once direct store tests for the three methods exist. Recommended: (a).

**Needed from Sam.** Which option.

**Reply (Sam, about 07:20 UTC).** "Your call on the three TestDBLockout_* tests - discuss with Astra if appropriate."

**Decision (orchestrator).** Option (a). The `api` session reruns the three cases against the real store on a test database, keeping the three names, as its own PR (`internal/api/lockout_test.go` only). The PR shows each test failing against a break of the behaviour it names: email normalisation removed, the failure count made global, the unlock made a no-op. Other tests in the file that need the fake (injected store errors) keep it. Nothing is deleted.

### New coverage the audit found missing (2026-12-14, decided by the orchestrator, for Sam's review)

Not in the brief's scope; recorded so you can decide.

- **34 public `*Store` methods that API handlers call have no direct test in `internal/store`** (`inventory-internal-api.md` section 6, finding API-19), against `dev/testing-pitfalls.md` section 7 ("Direct tests for every public store method"). Six have SQL filtering or pagination that only the HTTP tests cover: `AdminListAuditEntries`, `AdminListDeliveries`, `AdminListOrgs`, `AdminListUsers`, `ListFeedFetchLogsPaginated`, `GetCVEVersionRanges`. The `store-data` session is checking the list and sizing the work.
- **23 of the 45 security event types that `internal/api` emits are named in no API test** (`inventory-internal-api.md` section 4, finding API-20), among them `EventAuthAccountLocked`, `EventAuthPasswordChanged`, `EventAdminUserDisabled` and `EventAuthAPIKeyUsedAfterRevoke`.

**Needed from Sam.** Whether either is added in this campaign. My recommendation: the six filtered or paginated store methods and the three lockout methods, yes, because they are small and the brief names store behaviour tested only through HTTP; the event assertions, as a separate coverage pass.

**Decision (orchestrator, under the standing instruction).** As recommended. The `store-data` session adds direct `internal/store` tests for the six filtered or paginated methods and the three lockout methods, once its inventory has confirmed the list, as one PR that adds tests and changes none. The other 25 methods and the 23 event types are not done in this campaign; they are listed in `FINDINGS.md` for a coverage pass.

### Production changes that exist only to make tests cheaper or quieter (2026-12-14, the question; outcome in "Production changes: Astra's answer and what was decided" above)

Your brief limits the campaign to tests and test helpers, apart from defect fixes. The alert, notify and worker inventories found five places where the cheapest fix touches production code without changing what it does. None is started. The first is the second-largest saving in the whole suite, so a ruling on it is worth having early; the work it unblocks cannot start anyway until the fan-out-per-event change is on `dev`.

| # | Change | What it buys | Without it | Recommendation |
|---|---|---|---|---|
| 1 | `internal/alert`: the candidate cap (`candidateCap = 5000`, `evaluator.go:29`) becomes an unexported field of `Evaluator`, set to 5,000 in `New`, with a setter in `export_test.go` (compiled only for tests), beside the existing `SetChunkSize` and `SetDryRunTimeoutMS` | Four tests seed 5,000 to 5,100 CVEs each to cross the cap: 114 s of the baseline, and about 39 s more in the two tests that run after them. With a cap of 2 they need 3 or 4 CVEs | Set-based inserts save part of the 114 s but keep raw SQL with made-up `material_hash` values, which `dev/testing-pitfalls.md` section 7 forbids | Approve. The cap is the fail-closed guard for regex rules, so the PR keeps one test that `New` sets 5,000, every read of the constant must move to the field, and it gets the full Astra review |
| 2 | `cmd/cvert-ops`: move the blank import of `automemlimit` from `main.go` to a file built only on Linux | The test binary prints `ERROR failed to set GOMEMLIMIT ... cgroups is not supported` on every run on Windows and macOS, and so does a local `serve`. The library reads cgroup limits, which exist only on Linux | Setting `AUTOMEMLIMIT=off` in the test runner hides the line in campaign runs only | Approve |
| 3 | `internal/notify`: give `Dispatcher` a logger, as the worker has | Five warnings ("fanout: cve not found, using minimal snapshot") reach the default logger from parallel tests and cannot be captured per test | `testutil.CaptureDefaultLog`, which forces those tests serial | Undecided; goes to Astra with the consolidated findings |
| 4 | `internal/worker`: give `Pool` a logger | 70 unasserted log lines in test output | Leave the lines | Undecided, as above |
| 5 | `internal/secure`: give `EventWriter` a logger | 1,045 unasserted warning lines | `CaptureDefaultLog` in the writer tests, which are serial already; no production change | Take the alternative, no production change |
| 6 | `internal/alert`: an exported way to set the dry-run statement timeout (today `SetDryRunTimeoutMS` is in `export_test.go`, so only `internal/alert`'s own tests can call it) | The `internal/api` test `TestDryRun_StatementTimeoutAnswersTimeLimit` waits for the production 10 s timeout, serially: 10.2 s of the package's 139 s | Leave the test as it is | Undecided; with Astra |

Evidence: `inventory-internal-alert.md` (finding AN-2), `inventory-cmd-cvert-ops.md` (AN-41), `inventory-internal-notify.md` (AN-24), `inventory-internal-worker.md` (AN-33), `inventory-alert-notify-small.md` (AN-50), `inventory-internal-api.md` (API-2).

**Needed from Sam.** Yes or no on rows 1 and 2. Rows 3, 4 and 6 come back with a recommendation.

**Reply (Sam, 2026-12-14, about 07:17 UTC).** "If your codex collaborator agrees, I approve those two." Rows 1 and 2 were put to Astra in the orchestrator's second turn; the answer is recorded here when it arrives. Row 1 also waits for the fan-out-per-event work to merge.

### Two Vue components that nothing renders, with 19 tests (2026-12-14, ruled: delete)

**What was found.** No source file imports `web/src/views/FeedStatusView.vue` or `web/src/components/ErrorAlert.vue`. The routed feeds page is `AdminFeedsView.vue` (`web/src/router/index.ts:126`), which has no spec. `FeedStatusView.test.ts` (13 tests) and `ErrorAlert.test.ts` (6 tests) therefore verify code no user can reach. Evidence: `inventory-web-vitest.md`, finding WEB-10.

**Proposed, not done.** Delete each component together with its spec, in a change outside this campaign (it removes production code). The alternative is to keep them if one was meant to be wired up. Until you rule, the campaign leaves both components and both specs unchanged, including the two `FeedStatusView` tests whose assertions were found too weak.

**Needed from Sam.** Delete, or keep.

**Ruling (Sam, 2026-12-14, about 07:10 UTC).** Delete both components. The web session removes each component with its spec in one PR of its own, which names the 19 removed tests and shows that nothing else imports either file. The suite's Vitest count goes from 696 to 677 for this reason and no other.

**Done.** PR #343, merged at 07:40 UTC on 2026-12-14: both components and both specs deleted, the 19 removed test titles listed by name in the PR body, a whole-suite case comparison showing exactly those 19 removed and nothing else changed, `npm run lint`, `type-check` and `build` clean. The one living-document citation, a sentence in `PLAN.md`'s list of frontend features not yet built, saying the view existed without a route, was removed by the orchestrator.

### Product defect: two dialogs show "validation failed" without the field message (2026-12-14, fixed in PR #363, for Sam's review)

**What was found.** The server's validation problems carry `detail: "validation failed"` and put the field message in `errors[]` (`internal/api/watchlists.go:589-592`). `web/src/components/watchlist/AddItemDialog.vue:130` and `CreateWatchlistDialog.vue:80` display only `detail`. The tests did not catch it because their fake puts the field message in `detail`. Evidence: `inventory-web-vitest.md`, section 4 and "For Sam".

**Plan.** Not a security, tenant-isolation, data-integrity or API-contract path, and the server already sends the message, so this is a display fix: its own PR under TDD after the web test PRs, with the standard Astra review, listed here again when merged. Say so if you would rather decide the wording or placement yourself.

**Reply (Sam, 2026-12-14, about 07:10 UTC).** No preference. The fix goes ahead as planned.

**Placement (decided by the orchestrator at 08:17 UTC, for Sam's review).** The two dialogs need the same few lines: show the messages in `errors[]`, otherwise `detail`. The web session asked whether to write them once in `web/src/lib/api/problems.ts`, with a spec, instead of copying them into both dialogs. Yes, because the project rule is to avoid duplicated code. Conditions: TDD, the helper's spec and one failing spec per dialog first; the only callers in this PR are the two watchlist dialogs; other places that show only `detail` are listed in the PR body and recorded here, not changed. The PR is #363; it is listed here again when it merges.

**Merged (PR #363, 08:37 UTC, `c474e783`), for Sam's review.** `problemMessage` in `web/src/lib/api/problems.ts` returns the messages in `errors[]` joined with "; " for a 422, and the problem's `detail` otherwise; `AddItemDialog.vue` and `CreateWatchlistDialog.vue` call it. Two things the review rounds added: only a 422 reads `errors[]`, because on a 400 that field carries the Go decoder's error text (`internal/api/contract.go`), which should not be shown to a user; and a malformed 422 body (`errors` not a list, or entries without a message) falls back to `detail` instead of throwing. The dialog specs were shown failing first; the `AddItemDialog` fixture now has the shape the server sends, typed against the schema. Three Astra rounds; CI green on all eleven jobs; Vitest 694 cases.

**Not changed, for a later decision.** Other places in `web/src` show only `detail`: `components/settings/GroupDialog.vue` (two call sites), `components/settings/InviteMemberDialog.vue`, `views/CreateOrgView.vue`, `views/admin/AdminUsersView.vue`, `components/account/ChangePasswordCard.vue`, `components/account/MfaSettingsCard.vue` (two call sites), `components/mfa/MfaEnrollment.vue`, and `stores/auth.ts` (login, sign-in steps, password reset, email verification, logout). Whether their endpoints send `errors[]` on a 422 was not checked. If they do, they have the same defect and the same one-line fix.

### Coverage gap: no test changes a route parameter (2026-12-14, ruled: add the tests)

**What was found.** With the `watch(cveId, …)` in `web/src/views/CveDetailView.vue:164` disabled, all 39 tests of that view pass. `InvitationView.vue:25` has the same kind of watch, untested. `dev/testing-pitfalls.md` section 12 (frontend bug classes) records stale data on a route parameter change as a bug this project has had. Evidence: `inventory-web-vitest.md`, finding WEB-4.

**Not done.** Your brief scopes the campaign to cost, redundancy, inconsistency and shared helpers, not to new coverage. Recommended: one real-router test for each view, about two tests. **Needed from Sam:** add them in this campaign, or leave for a coverage pass.

**Ruling (Sam, 2026-12-14, about 07:10 UTC).** Add them. The web session adds one real-router test per view, each shown failing with the view's `watch` disabled.

**Done (PR #361, merged 08:18 UTC).** `CveDetailView.routing.test.ts` and `InvitationView.routing.test.ts` mount `RouterView` over the app's routes, change the parameter, and assert the new data, the exact GET calls and that the same component instance is still mounted. Both failed with the watches disabled. The Vitest suite is 679 cases.

### Tenant-isolation tests strengthened in PR #356 (2026-12-14, merged, for Sam's review)

The brief asks that changes on tenant-isolation paths be listed. No production code changed; two tests that could not fail now can.

- `TestWithBypassTx_SetsSessionVar` (`internal/store/store_test.go`) called a bypass method through the superuser pool, which ignores row-level security, so it passed whatever the bypass set. It now also reads an `org_members` row through the application role with no org context, which only `app.bypass_rls` makes visible. Break: `SET LOCAL app.bypass_rls = 'on'` replaced with `SELECT 1` in `store.go:78`; the test fails with "app role through the bypass read member <nil>, want role admin".
- `TestOrgTx_FailClosed` (`internal/store/org_tx_test.go`) discarded the error of the insert it depends on and never checked that a row existed, so an empty table passed it. It now checks the setup, asserts that the superuser sees the row, keeps the zero-rows assertion for the application role without `app.org_id`, and adds a positive control with `app.org_id` set. Break: the `org_members` policy in migration 000051 changed to `OR true`; the test fails with "expected 0 rows with no app.org_id, got 1".

The same PR adds direct store tests for nine methods that had none (four site-admin lists, the feed fetch log page, CVE version ranges, three login-lockout methods), called through the application role where the method uses the bypass. One of them, `cursor_needs_both_parts`, records that a cursor with a time and no ID is ignored and the first page is returned; that is the current behaviour, written down, not a judgement that it is the right behaviour.

## Decisions

### D1. Coordination with other sessions on the host (2026-12-14)

**Decision.** Before any test run, the orchestrator messaged the two laserfiche-cli-mcp orchestrators ("Integration test coverage audit across .NET and Go MCP", "Unit test suite audit and fixes") and the CVErt-Ops session "Define and enforce org suspension". Agreed rules offered to all three: nobody runs `docker desktop restart` without messaging the others first, and each session announces a full-suite or timing-sensitive run before it starts.

**Alternatives.** Run without coordination and treat every Docker failure as noise. Rejected: a Docker restart kills the other sessions' containers, and timings taken during another session's full run are not usable.

**State of other work on `dev` at the start.** Open PRs to `dev`: three Dependabot bumps (#321 `doyensec/safeurl`, #322 oxlint, #323 `golang-jwt/jwt`), one old docs PR (#108). PR #324 (org suspension decided at the event write), which changed test files in `internal/alert`, `internal/api`, `internal/store` and `migrations`, merged while the audit was being scoped, so the audit baseline is `origin/dev` at `36c52358`.

**Replies (2026-12-14, about 06:47 UTC).** Both laserfiche orchestrators accepted the rules as written. Neither campaign uses Docker. The unit-test orchestrator had CPU-heavy runs in the same half hour as this campaign's Go baseline (a contract suite, a 30 s `go test`, a 6-minute pytest run), which is recorded with the baseline timings. The org-suspension coordinator agreed on Docker restarts and run announcements, and its child session "Make orphan recovery track fan-out per event" sent the list of files its next change will touch: test files in `internal/store`, `internal/alert`, `internal/notify`, `migrations` and three in `internal/api`, plus the pitfalls documents. The list is in `CAMPAIGN.md` section 3. No campaign session changes those files until that work is on `dev`, which will hold back some `store-data` and `alert-notify` fix units.

### D2. Five child sessions, one per file-disjoint area (2026-12-14)

**Decision.** Five persistent child sessions own the audit and the later fixes for one area each: `api` (`internal/api`), `store-data` (store, migrations, merge, ingest, feeds), `alert-notify` (alert, notify, workers and the small leaf packages), `infra` (`internal/testutil`, the Compose test, the CI workflow, shared helpers) and `web` (Vitest). Four run on Opus 5.5 at high effort, `web` on Sonnet 5.5 at high effort. Each has its own Astra session. Only `infra` changes `internal/testutil`. The area table is in `README.md`.

**Alternatives.** Split `internal/api` between two sessions: rejected with Astra, because its tests share HTTP and authentication fixtures (`internal/api/auth_test.go`), so two owners would collide in the same helper files. One session per package: rejected, it exceeds the cap of eight agents. Separate audit sessions and fix sessions: rejected, because the desktop app cannot start a session in a turn that another session's message triggered, so every session had to start in the first turn, and a fix session would have had to learn again what the audit session already knew.

**Why.** File-disjoint areas let PRs land in any order. One owner for `internal/testutil` prevents five sessions from adding five versions of the same helper.

**Budget.** Sam's cap is eight agents at once, counting Claude sessions and Codex turns in flight. Orchestrator plus five children leaves two Codex turns in flight. The rule in `CAMPAIGN.md` section 5 is a convention (`codex-collab list` before each turn), not an enforced lock. The `web` session is closed when its bounded work is done.

### D3. Depth of the Vitest audit (2026-12-14)

**Decision.** Full inventory of all 50 files. Fixes limited to one or two PRs: shared setup helpers, measured environment cost (every file runs in jsdom, including pure-utility files), tests shown to assert only their own mock (reported to Sam, not rewritten), and provably identical duplicates.

**Why.** The whole suite took 17.95 s in the baseline run (696 tests; Vitest's own split, summed over workers: environment 176.95 s, import 158.61 s, transform 37.55 s, tests 22.13 s). It is about 5% of the default run's wall-clock, so a deep rewrite cannot pay for itself. The per-file environment and import cost is larger than the tests, so that is where a saving could be. Astra agreed and added teardown hygiene (global `fetch` replaced and not restored) to the inventory.

**Alternatives.** Skip Vitest: rejected, Sam put it in scope and the mock-only question applies to it. Audit it as deeply as the Go suite: rejected on cost.

### D4. What is measured, and what the measurements can show (2026-12-14)

**Decision.** The baseline is one `go test -json` run per package, one package at a time, without `-race`, on `origin/dev` at `36c52358`. The same method is used after each wave of merges for the affected packages, so before and after are comparable package by package. The single full `go test ./... -p 2` run at the end of the campaign is a correctness gate. Its wall-clock is recorded and is not compared with the per-package baseline.

**Alternative, from Astra.** Take a full `-p 2` baseline before any fix so that the final run has a matching "before". Not adopted: it costs one more full-suite run on a shared host, and the campaign's claims are per package and per test, which the serial runs already support. If Sam wants a whole-suite before-and-after figure, the comparison available is against the 189 to 384 s range recorded on 2026-11-03 (`dev/implementation-log/2026-11-03T0747Z-*`), which was taken under different load.

**CI.** Run history holds only `-race` runs, so the incremental cost of `-race` in CI cannot be measured from it. The audit reports job durations and does not propose removing `-race`. Two recent successful runs (2026-11-18 on `main`, 2026-12-09): API shards about 4 to 4.5 minutes each, Store shards 1.5 to 3 minutes, `Test: Other` 5 to 6 minutes, Web under 2 minutes. `Test: Other` is the critical path.

### D5. Merge gate for PRs to `dev` in this campaign (2026-12-14)

**Decision.** A fix PR merges on targeted runs of the affected tests plus the criteria in `CAMPAIGN.md` section 10. The full suite is not run per PR.

**Conflict noted by Astra.** The project `CLAUDE.md` says to run `go test ./... -count=1 -timeout=600s` on a branch before merging it to `dev`. Sam's instructions for this campaign set a different gate (targeted tests per PR, the affected packages once on `dev` after each wave, one full run at the end), and his global rules on test runs say the same. The campaign follows Sam's instructions for the campaign. The compensating checks are the per-wave package runs on `dev` and the final full run.

### D6. Vitest fixes: two test PRs, and the 20 tests that miss their named behaviour are strengthened (2026-12-14)

**Decision.** The `web` session goes on to its fix plan now, before the Go findings are consolidated, because no file under `web/` belongs to another area. Two test PRs, as proposed in `inventory-web-vitest.md`: (1) run the seven DOM-free spec files in the node environment and measure pre-bundling of `reka-ui`, adopting the second only if the gain exceeds timing noise; (2) shared helpers in `web/src/__tests__/`, typed fixtures, teardown hygiene, and stronger assertions for the tests found to pass while the behaviour in their title is broken.

**The 20 tests.** The inventory found 20 tests that still pass when the behaviour they name is broken (19 shown by breaking the production code, 1 by reading it). None asserts only what its own mock returned, so none falls under the rule that such tests go to Sam before anything is done. Each gets the stronger assertion tabled in the inventory, and the PR shows the new assertion failing against the same break. The two `FeedStatusView` tests among them are not strengthened: Sam ruled that the component and its spec are deleted (see "Flagged for Sam"), so 18 are strengthened.

**Alternatives.** Report the 20 and change nothing: rejected, a stronger assertion cannot weaken the suite and every test name is kept. Fold table-shaped blocks into `it.each`: rejected by the web session, it renames cases to save lines only.

**Made by the orchestrator alone** at about 07:05 UTC, because both Codex slots of the campaign were in use. It goes to Astra with the consolidated findings.

### D8. Order of the shared-helper work in `internal/testutil` (2026-12-14, decided by the orchestrator, for Sam's review)

**Decision.** The order the `infra` session proposed in `inventory-internal-testutil.md` section 8 is accepted: (1) `SeedCorpus` and `GoldenPatch` without `t.Setenv`, with a strict `TestSeedCorpus`; (2) the corpus template `NewCorpusDB`; (3) one shared SMTP sink per test binary with per-test mailboxes; (4) `NewTestDB` closes its `*sql.DB` handles; (5) file-copy clones, only if an experiment shows a gain; (6) a merge-backed bulk CVE builder with EPSS and timestamp helpers; (7) store-level helpers on `TestDB`; (8) `MockOIDC` options; (9) the package's own container tests.

**The SMTP sink is built.** The first inventory did not propose it, because sharing saves only a few seconds. The `internal/api` inventory changed that: 14 password-reset tests send to whatever listens on the host's port 1025, which is the developer's Mailpit when it runs. That is a test that is not hermetic, so the sink is worth building for correctness, and the `infra` session agreed.

**Order changed at 09:42 UTC on 2026-12-14, after units 1 to 3 had merged** (PRs #353, #377, #389). After unit 4, the store-level helpers on `TestDB` (7) and the `MockOIDC` options (8) come before the bulk CVE builder (6). Reason: the `store-data` and `api` sessions can adopt 7 and 8 at once in files nobody else holds, while four of the builder's five consumers are `internal/alert` tests in files the fan-out work holds, and the candidate-cap change removes the need for most of the 5,000-row seeds when it lands. Unit 5 is cut to its experiment, with a fifteen-minute limit. One small unit is added: an exported fixture client, so the `epss` golden test can drop its own copy of the key-stripping transport (from the review of PR #375).

**The unit 5 experiment ran, and it changed the plan again (10:01 UTC).** As an exception to the named-tests rule, the `infra` session ran `internal/store` as a whole package four times with an uncommitted switch, interleaved: 30.94 s and 30.91 s with the current clone strategy (`WAL_LOG`), 25.65 s and 27.21 s with `STRATEGY FILE_COPY`; the slowest clone fell from about 500 ms to under 300 ms; 774 cases passed in each run. That is 12 to 17 % of the package for a few lines. The open risk is that `FILE_COPY` forces a checkpoint per `CREATE DATABASE`; the `infra` session's Astra reviews that as a design question (cost under many concurrent clones in a write-heavy package, the two templates, failure paths, CI's runners). If it finds no blocker, the change goes ahead of unit 7, with one more interleaved set on `internal/api` and a test that pins the strategy. Astra's answer (the `infra` session's turn 21, about 10:10 UTC): no blocker. The test cluster runs with `fsync`, `synchronous_commit` and `full_page_writes` off, concurrent clones can share a forced checkpoint, and every `DROP DATABASE` already forces one; the corpus template's one-time creation stays on `WAL_LOG`. It expects a smaller gain or none on CI's 4-vCPU runners under `-race`, and asked for a serial-heavy package as well, so a set on `internal/alert` was added. If that set shows a slowdown, the result is recorded and the change is dropped; a per-package choice is not worth its machinery.

**Outcome (10:20 UTC): not adopted.** The `internal/api` set showed no gain: 56.77 s and 57.22 s with `WAL_LOG`, 56.87 s and 57.12 s with `FILE_COPY`, 1,039 clones per run, and a slower clone median with `FILE_COPY`. A gain in one package and none in the package with the most clones does not justify changing how every test database is created. The `internal/alert` set was stopped after its first run. The numbers, the method and Astra's analysis are in `inventory-db-lifecycle.md` section 4 (PR #410). Units 7 and 8 followed (PRs #413 and #418), then an exported fixture client (PR #420). A small unit was also added and done between units: the message body in the SMTP readers (PR #404), so API tests can assert the link in a mail.

**Not done:** golden patches cached per binary (callers modify the patch they receive, and the measured fetch cost is small), and an option to inject the adapters' rate limiters (a production change; the template pays those waits once per binary).

### D9. Campaign PRs that change code wait for green CI, now that CI runs for `dev` (2026-12-14, decided by the orchestrator, for Sam's review)

**What changed.** The brief says CI runs only for `main` and the local runs are the gate. PR #355, from another session, merged at 08:21 UTC and made the CI workflow run for every pull request to `dev`.

**Decision.** From 08:30 UTC a campaign PR that changes Go or web code merges only when its CI run has finished with every job passing. The local criteria of D5 all still apply. Documentation-only PRs do not wait.

**Why.** CI is the only evidence on Linux and under `-race` for most packages, and it costs nothing (the repository is public). It also runs on the merge of the PR with `dev`, so a PR that is red on Linux and merged anyway makes every later PR's run red, in this campaign and in the other sessions' work. Waiting about six minutes per PR, more when runs queue, is the smaller cost.

**What it does not change.** Nobody in the campaign opens or pushes to a `dev` to `main` PR. The per-wave package runs on `dev` and the final full run stay, because CI does not run on pushes to `dev` and does not measure time on this host.

**State when decided.** The CI run on PR #355 itself, which included every campaign merge up to #353 and #359, passed at 08:20 UTC. PRs #361, #362 and #364 merged before CI covered them; the next green run on any PR covers them, because it runs on the merge with `dev`.

**For the infra session's CI unit.** Its premise ("CI does not run for `dev`") is gone, and `.github/workflows/ci.yml` now reads the Go version from `go.mod`. The unit is re-scoped from what remains of its inventory (`inventory-ci.md`) after #355.

### D10. After the API helper pilot: the bulk conversion of `internal/api` tests is not assigned (2026-12-14, decided by the orchestrator, for Sam's review)

**What the pilot was for.** `FINDINGS.md` rank 4f: registration and login over HTTP run Argon2id twice per test in several hundred `internal/api` tests. PR #366 (merged 08:41 UTC as `3c6cfc3d`) added a server builder, one request helper and two caller helpers that create a signed-in user through the store, and converted 48 of the 51 tests in `orgs_test.go`. Its numbers were to decide five further conversion units.

**What it showed.** No saving at the default parallelism on this host: ten alternating runs, two base runs of identical code 50 % apart, and every run of the converted state overlapping another session's database run. One usable pair at four slots: 0.24 s to 0.17 s median per converted test. Lines: `orgs_test.go` 170 fewer, the new helper file 162. Case set identical; six break tests each went red. Numbers and method: `dev/plans/2026-12-14-test-audit-api-u4a-plan.md`.

**Decision** (Astra, orchestrator's turn 5, "agree with changes"; reply at `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-orch/turn-005.reply.md`):

1. **The bulk conversion to the caller helpers is not assigned.** The saving is not established: one pair is an observation, not a bound. The remaining units name 30 files with about 435 test declarations before unsuitable tests are excluded (Astra's count; the inventory's 663 includes authentication tests that must keep the real flow). Each conversion needs a check, per test, that the test does not depend on a side effect of registration or login. That review cost and regression risk are certain; the saving is not. The helpers stay for new tests and for files a unit touches for another reason.
2. **A drift guard is assigned now** (the `api` session, after its parallel-corpus PR). The 48 converted tests depend on the helpers producing what registration and login produce. One test registers and logs in two users over HTTP in one database, creates them with the helpers in another, and compares the user rows, the bootstrap org, the memberships and an authenticated `/auth/me`. If registration later gains a side effect in that state, the guard fails instead of 48 tests silently testing a state production no longer produces. Astra found no discrepancy today.
3. **One small PR adopts the request helper where it is purely mechanical,** last in the `api` queue, starting with `groups_test.go`. Server builders are converted only where their configuration equals the shared builder's. The reason is duplicated lines (`FINDINGS.md` section 3: 74 request helpers, 161 literal CSRF headers, 367 dropped `http.NewRequest` errors), with no timing claim. The orchestrator decides on a second such PR from the first one's line reduction.
4. **A misuse found on the way is fixed separately:** `auth_test.go:2274-2289` calls a request helper from worker goroutines, and the helper can call `t.Fatalf`, which Go allows only on the test goroutine.

**Not done, and what would settle it.** The cheapest measurement of the Argon2 cost where it matters (4 vCPUs, `-race`): the 51 tests at commits `a80f195a` and `7690b4d6`, four slots, alternating twice in each direction on a quiet host, Linux if possible. Astra would leave it optional and so does the orchestrator: this host was not quiet at any time tonight.

**Outcome of item 3 (11:18 UTC): one PR, and no second.** PR #426 (`a2b038bb`) turned the ten request helpers in `groups_test.go` into one shared-helper call each, signatures unchanged, and 23 server constructions into the shared builder. The file went from 1,041 to 968 lines, about 7 %. Case set identical; a CSRF break and a builder break each went red. The `api` session's assessment, with which the orchestrator agrees: the gain is lines and one shared header policy, with no run time saved and no defect found. No further adoption PR is assigned.

**For you.** If you want the conversion done anyway, for the suite's speed in CI or for uniform test setup, say so: the helpers and the per-test check list in PR #366's body are the template, and 19 of the files are held by other open work, so it would run in several passes.

### D11. Candidate-cap plan: two rulings on Astra's plan review (2026-12-14, decided by the orchestrator, for Sam's review)

The `alert-notify` session's plan for the candidate-cap change (approved by you under Astra's conditions, "Production changes: Astra's answer and what was decided" above) went through its own Astra plan review, which left two questions for the orchestrator. No cap code is written until the fan-out PR merges.

1. **The small-cap batch and EPSS tests may drop below one 1,000-row page.** The condition "tests that cross the 1,000-row page keep doing so; three rows no longer do" comes from Astra's sentence "preserve multi-page coverage separately, since three rows no longer cross `candidatePageSize`", which names the existing page tests as the starting point. Those tests satisfy it: `TestEvaluateBatch_PaginatesMultiplePages` runs 1,050 CVEs through the production page size end to end, and the batch and EPSS pagers each have a test with two-row pages (`batch_candidates_test.go`). Batch and EPSS runs reach the pager through one shared call that passes the page size (`evaluator.go:255`). Conditions: the 1,050-CVE test keeps 1,050 rows at the production page size (no page-size setter, also not for `FINDINGS.md` rank 5); the two pager tests are unchanged; the plan cites the shared call, and if the fan-out PR separates the two paths the EPSS test stays above one page; one more break (the paging loop stops after the first page) shows all three tests fail.
2. **One whole-package run of `internal/alert` is allowed for this PR,** on its final commit before it opens, through the runner, after a line to the orchestrator (who checks that no other announced run of that package is going). The change is to production code that every evaluator test constructs, so named tests cannot be traced to it. No second run without a relevant change. CI's run of the package under `-race` must be green on the PR's head as for every code PR. The `keptingest` tests are compiled with `go vet -tags keptingest ./internal/alert` and never run.

### D12. Three changes to the CI workflow go ahead as one PR (2026-12-14, decided by the orchestrator, for Sam's review)

**What.** The audit found three things in `.github/workflows/ci.yml` (`FINDINGS.md`, the paragraph on other `infra` findings; `inventory-ci.md`). PR #355 from other work changed only the triggers and the Go version source, so all three still apply:
- each of the four API and store shard jobs runs `go vet` on its package, which the `Test: Other` job's `go vet ./...` already covers (33 to 66 s per shard);
- the `go test` timeouts are 1,800 s and 900 s, above the jobs' 15-minute limit, so a stuck test binary is killed by the runner with no Go stack dump; `-timeout=10m` gives the dump first;
- `govulncheck@latest` is not pinned, while the linter is.

**Decision.** The `infra` session makes the three changes in one PR, one commit each so that any one can be reverted alone, after its helper units. Conditions: it shows that no package ends up vetted by no job; it gives each test job's longest observed duration beside the new timeout; it checks the current `govulncheck` release on the web before pinning, as the repository's dependency rule requires; the PR's own CI run is the evidence, all eleven jobs green, with job durations beside a recent run; an Astra review of the diff asks whether any path now skips a check that ran before.

**Why it is the campaign's to do.** The brief asks for the default run's cost and consistency, and these are in the audit's findings. The change is to CI configuration, not to product code.

**For you.** The workflow also runs for pull requests to `main`, which only you open; the PR body states exactly what changes for those runs. If you would rather make CI changes yourself, close the PR: nothing else in the campaign depends on it.

**Outcome (11:17 UTC): merged as PR #423 (`9af85aaf`),** three commits, so any one of them can be reverted alone. What the orchestrator checked in the PR's own run (49271527019, all eleven jobs green on the head commit): the `Test: Other` job's `go vet ./...` step ran and passed in 42 s; an API shard job has no vet step and its tests passed; the scan job installed `govulncheck@v1.11.0` and printed "No vulnerabilities found." in the same 3 s as a run with `@latest`, so the pinned binary loads the module. Durations are single runs and establish no saving per job. The saving the PR states is the removed steps: 28, 53, 23 and 33 s in the comparison run, 137 s of runner time, off those four jobs and not off the workflow's wall-clock, because `Test: Other` is still the longest job. The margin for the timeout: the slowest test binaries in the latest run before it were `internal/alert` at 129 s and `internal/check` at 89 s, against 600 s per binary. Astra's review found no path that skips a check and added one qualification, which the PR states: the lower timeout makes a stack dump likelier, not certain.

### D13. The merge tests keep their own ingest helper (2026-12-14, decided by the orchestrator, for Sam's review)

**What.** The audit's unit for shared setup helpers (`FINDINGS.md` section 3, the `TestDB` methods) included replacing the 58 calls of `mustIngest` in `internal/merge` tests with `testutil.TestDB.MustIngest`. The `store-data` session asked before doing it and recommended against.

**Decision.** `internal/merge` keeps its local `mustIngest`. `MustIngest` is used only inside the three store-side helpers where an ingest is setup (`ingestPatch`, `ingestFixStatusPatch`, `ingestBareCVE`), in files nobody else holds.

**Why.** The finding was copies of one helper across packages. Since PR #388 `internal/merge` has one copy, so nothing is duplicated there. All 58 calls are in `TestIngest_*` tests, where the ingest is the behaviour under test, and the shared helper reports a failure as "setup: Ingest(...)", which would point a reader at the wrong step. Removing that prefix from the shared helper would make the label less accurate for every caller that does use it for setup.

**For you.** Nothing to decide unless you want one ingest helper everywhere regardless: then the shared helper's message loses its "setup:" prefix first.

### D14. One test case removed, with the test that covers it instead (2026-12-14, decided by the orchestrator, for Sam's review)

**What.** `TestWithoutNVDAPIKey_DropsTheHeader` in `internal/feed/epss/golden_test.go` is gone since PR #436 (11:48 UTC). It is the only test case the campaign has removed outright; every other change kept, renamed or moved its cases. The campaign itself had added it, in PR #407.

**Why it could go.** It tested a transport local to that golden test, which dropped the NVD API key so that a developer's real key never reaches the fixture server. PR #436 replaces that transport with the shared fixture client from `internal/testutil` (PR #420), so the code the test exercised no longer exists.

**What covers it now.** The removed test asserted three things: the server received one request, the request carried no `apiKey` header, and the caller's own request still held exactly the value it set. `TestFixtureTransport_DropsCredentialHeaders` in `internal/testutil/fixturetransport_test.go` asserts the same three on the shared transport, for `apiKey` and for `Authorization`. The third assertion was weaker there (the caller's header non-empty) until PR #438, which the `store-data` session's reviewer asked for and which merged eighteen seconds before PR #436, in that order on purpose. The EPSS golden test's fixture server still rejects any request that carries the key.

**For you.** The brief asks that a proposed deletion goes to you. This one was decided without waiting, under your instruction not to block: the test's subject was deleted, and an equivalent test exists on its replacement. If you want the removed test back as a second check through the public `NewFixtureClient` in the `epss` package, it is fifteen lines.

### D15. Tests that share the default HTTP transport: fix the exposed sites, leave the rest (2026-12-14, decided by the orchestrator, for Sam's review)

**What happened.** One test in `internal/testutil/reroute` failed once in CI with "http: CloseIdleConnections called". The `infra` session found the cause in the Go 1.27.5 source and reproduced it on Linux under the race detector: for a response with no body, Go's HTTP transport returns the connection to its idle pool before it hands the response to the caller, and every `httptest.Server.Close` closes the idle connections of the shared `http.DefaultTransport`. A parallel test's server close can therefore close another test's connection while its request is still in flight. Measured rates: 4 failures in 25,000 runs of that package's tests as they were, and 128 of 3,000 round trips when a trace hook places the close inside the gap on purpose. With `reroute.To` forwarding through its own copy of the transport, both are 0 (PR #470).

**The question.** The same exposure exists wherever a parallel test receives a bodyless response through the shared transport. The `infra` session and its reviewer counted those sites by reading each handler.

**Decided.**
- The sites that are exposed get the same small fix, each in its owner's area: the fixture transport in `internal/testutil` (two of its own tests receive a 204) goes to `infra`; `scimRequest` and the MCP legacy handshake in `internal/api` go to the `api` session; two User-Agent tests in `internal/feed` go to `store-data`. Each PR shows failures before and none after with a temporary copy of the trace-hook probe, and an unchanged case set.
- `NewURLRewriteTransport`'s eleven callers are left as they are: every handler behind them writes a body, so none is exposed today.
- A pitfalls entry (in `dev/testing-pitfalls.md`, when the fan-out work releases that file) states the rule: a parallel test sends through its test server's own client or a private transport, not through `http.DefaultTransport` or `http.DefaultClient`.

**Outcome (22:12 UTC on 2026-12-14).** All assigned sites are fixed: PR #474 (feeds), PR #480 (the fixture transport), PR #489 (SCIM and one delivery test, a site Astra's plan review added) and PR #495 (three MCP sites). Each showed failures under a temporary trace-hook probe before the change and none after, with its case set unchanged.

**Why fix sites this rare.** Each fix is a line or two, and a red CI job in an untouched package costs an investigation every time it happens, under this campaign's own rule.

**Not decided.** A lint rule against `http.DefaultClient` and `http.DefaultTransport` in test files would stop new sites. It is not proposed yet: the `infra` session is first assessing a lint rule for hand-made default-logger swaps, and the two can be judged together. Counted at 21:13 UTC by the `infra` session: such a rule would have 31 findings today, in 19 files. It is not proposed: most of those sites receive responses with bodies and are not exposed, so the rule would cost 31 edits or suppressions to prevent a failure seen once.

### D16. A lint rule against hand-made default-logger swaps in test files (2026-12-14, decided by the orchestrator, for Sam's review)

**What.** The `infra` session is to add a `forbidigo` rule to `.golangci.yml` that refuses `slog.SetDefault`, `log.SetOutput`, `log.SetFlags` and `log.SetPrefix` in test files outside `internal/testutil/defaultlog`. Its assessment with the pinned golangci-lint 2.15.0: three small edits to the configuration, 0 findings on `dev` today, and a trial caught a direct call, an aliased import and a function value.

**Why.** The logger-swap defect (`FINDINGS.md` section 4) was fixed at all 14 sites, and nothing stopped a fifteenth from being written. The rule costs nothing today because there are no uses, and it points a contributor at the `defaultlog` package.

**Limits.** Production code is not covered: `cmd/cvert-ops` sets the default logger on purpose. A similar rule for `http.DefaultClient` and `http.DefaultTransport` in test files is not part of this; it would have findings today, and the session reports their count so that it can be judged.

**Sam approved it himself, before this entry was written.** The `infra` session reports that Sam typed in its session at about 20:56 UTC: "I approve the forbidigo changes in a separate PR", and later "You own landing the PR too after one codex review". The orchestrator did not know this, wrote this entry as its own decision, and then told the session that its PR's statement "Approved by Sam" was false. That was the orchestrator's error and it was withdrawn. PR #476 is landed by the `infra` session on green CI, as Sam instructed.

### Instructions Sam gave to child sessions directly (2026-12-14, record)

Sam can type into any child session, and the orchestrator does not see those messages. Two are known, both as reported by the session concerned: the lint rule above (`infra`), and a production fix in `internal/feed` (`store-data`): "If so, just do it", for making `UserAgentTransport.RoundTrip` clone the request before it sets the User-Agent header, on the condition that it is an unambiguous correctness fix. When a child reports such an instruction, the orchestrator asks for Sam's words and records them here; it does not treat the report as false because it did not see the message.

### D17. The dry-run timeout test measures its wait on the database's clock (2026-12-14, decided by the orchestrator, for Sam's review)

**The problem.** `TestDryRun_StatementTimeoutAnswersTimeLimit` (`internal/api/dry_run_failure_test.go:128`) holds a lock, posts a dry-run, and requires a 503 with the time-limit problem type and an elapsed time of at least 10 s. The 10 s timer is PostgreSQL's `statement_timeout`, counted inside the Docker VM. The elapsed time is `time.Since` in the test process on the host. On 2026-12-14 the VM clock ran fast against the host after a resume from sleep, and the test failed on unchanged `dev` twice (9.59 s at 20:37 UTC, 9.91 s at 22:15 UTC), with the correct response both times. On a healthy host it passes with about 0.2% to spare (10.02 s in wave 4).

**Options considered.**
- Wait for the clock, or restart the WSL VM. Rejected: the restart kills every session's containers, and a margin of 0.2% means the test can fail again on any host whose two clocks differ slightly.
- Lower the bound, for example to 9 s. Rejected: it loosens an assertion, which the brief forbids, and the number would be arbitrary.
- Measure the wait on the timer's own clock. Chosen: the test reads `SELECT clock_timestamp()` from the database before the requests and after each answer and requires that difference to be at least 10 s. The readings bracket the request, so the difference can only be longer than the statement's wait. The bound stays at 10 s and now compares one clock with itself.

**Outcome.** PR #500, merged at 22:31 UTC on 2026-12-14 as `b8f5c952`. Astra's review found no request, transaction or connection-pool ordering that makes the database-clock difference shorter than the statement timeout; the one exception is the database server's own clock stepping backwards, which the test comment states and for which no tolerance was added. `internal/api` passed whole-package on `dev` at 22:32 UTC.

**Assigned** to the `api` session at 22:16 UTC, with a break (a shortened statement timeout must turn the test red) and an Astra review that is asked whether any ordering lets the database-clock difference fall short of the statement's wait. If reading the database clock does not work in that test, the session stops and reports options.

### D18. The campaign lands the work of draft PR #574 in a successor pull request (2026-12-25, decided by the orchestrator on Sam's "You decide")

**The problem.** On 2026-12-22 the fan-out work merged (PR #540) and the held units were released. Ten minutes later a session the campaign cannot identify (no session in the desktop app's list has its branch, `claude/alert-and-notify-tests`) opened draft PR #574. It contains the candidate-cap change of D11 and most of the `alert-notify` session's held units, and it changes the files of the `store-data` session's second unit. Both children stopped before pushing duplicates. Their read-only review (`review-pr-574-alert-and-notify-tests.md` in this directory) found the code good and found that the pull request shows no case set by name, no break runs and no review. PR #574 has had no commit since 23:16 UTC on 2026-12-22. Sam was asked on 2026-12-22 which session owns it and whether the campaign stands down; his answer on 2026-12-25 was "You decide".

**Options considered.**
- Land the children's own versions and let #574 conflict. Rejected: #574 covers more findings, some of its tests are stronger, and two versions of one change waste one of them.
- Wait for #574's owner. Rejected: nobody has worked on it for two and a half days, and every remaining campaign unit in three packages is held by it.
- Push the missing evidence and fixes to #574's branch. Rejected: two writers on one branch, and the owner cannot be told.
- A successor pull request from a campaign branch that starts at #574's head. Chosen.

**Decision.** The `alert-notify` session creates `claude/test-audit-alert-notify-tests` from #574's head, merges `dev`, and adds what a campaign pull request needs: the case set before and after by name, break runs (the cap, each helper, each strengthened test), timings for the tests that now seed thousands of CVEs through the merge pipeline, race and lint results, one Astra review, and the two leftovers of the review (a stale cursor comment and the SMTP dial check without a trailing colon). It does not push to, edit or close #574. The orchestrator comments once on #574 with a link when the successor is open. The children's own duplicate branches stay local and unpushed (`claude/test-audit-alert-cap` at `66fb117c`, `claude/store-activation-bulk-ingest` at `5c37691a`). The `store-data` session's remaining units in those files follow after the successor merges.

**A production change carried by #574, listed here for Sam's later review.** `RecordAlertEvent` (`internal/store/alert_rule.go`) returns `ErrFireWithoutPayload` and records nothing when an unsuspended org's match has no payload; before, it stored an event that could never be delivered. The orchestrator judges it an unambiguous, safe correctness fix under the brief, on the child's reading that the one production caller always passes a payload. It stays in the successor with its test and a break run. If the child finds any caller that can reach it without a payload, it comes out of the pull request and becomes a question for Sam.

**If #574's owner resumes.** The child checks #574's head before opening the successor and stops if it moved.

**Outcome: overtaken, nothing was done.** PR #574 merged at 08:45:00 UTC on 2026-12-25 as `d17006cb`, four minutes after the read this decision was based on and about a minute before the child got its brief. The child found the merge before creating a branch; no successor exists. By its reading of `dev`, the merged pull request fixed both leftovers of the review and its body now carries case counts, break groups, timings, lint and race results, none of which the campaign has reproduced. What the campaign does instead is in "From PR #574" in the top section.

### D19. One exception to the file rule: PR #592 merged while draft PR #591 changed the same file (2026-12-25, decided by the orchestrator, for Sam's review)

**The problem.** `CAMPAIGN.md` section 3 says a file changed by another session's open pull request belongs to that session until it merges. The `store-data` session opened PR #592 with three added lines in `internal/store/alert_rule_test.go` (inside `TestListAlertRules_StatusFilter`). Draft PR #591 (branch `claude/rule-activation-version`, another session's) had opened between the child's two file checks and appends a new test at the end of the same file. The child had chained its push to the second check, so the pull request opened before it read the result; it reported this itself.

**Options considered.** Take the three lines out and add them after #591 merges; or keep #592 as it is.

**Decision.** Keep it. The rule exists to stop two writers colliding or one overwriting the other. The two changes are in different places, the child's test merge of the two heads (`977cd5ac` and `427351b7`) was clean at 09:23 UTC and again just before its ready line, and the child's work was committed before #591 existed. The pull request's body names the overlap and both commits.

**Outcome.** PR #592 merged at 09:31 UTC on 2026-12-25 as `13fa6020`. #591 was still a draft then.

**Rule kept from this.** A session reads the result of its open-pull-request check before it pushes; a push is never chained to the check it depends on.

### D20. API timestamps depend on the server's time zone: fix it in the connection pool (2026-12-25, decided by the orchestrator, for Sam's review)

**The problem.** The final full-suite run on this host (process time zone US Central) failed twelve report schedule cases: the API answered `next_run_at` as `2026-12-25T03:59:01-06:00` where the tests expect `2026-12-25T09:59:01Z`. The `api` session read the code on dev `e5f571a6` and found the tests right and the API wrong, across the API and not only in reports. pgx returns every `timestamptz` in the process's local zone, and most handlers format it without `.UTC()`: `reports.go` on no timestamp, about 60 other `Format` calls in `internal/api`, and about 25 response fields typed `time.Time`. `cves.go`, `whoami.go`, `scim_users.go`, the page cursors and the MCP tools do convert. `scim_groups_handler.go` formats the local time with a literal `Z` in five lines, so outside UTC it names the wrong instant. `PLAN.md` says all timestamps are UTC ISO 8601. A server whose process zone is UTC answers correctly; the shipped image sets no zone and CI runs in UTC, which is why nothing showed it.

**Options considered.**
- `.UTC()` at the `reports.go` sites only. Rejected: it makes the failing tests pass and leaves the rest of the API wrong.
- `.UTC()` at every site. Rejected: about 85 edits, five of them in a file another session's draft pull request holds, and the next handler can forget it.
- One setting on the connection pool: the `timestamptz` codec scans into UTC, from one function used by the production pool and the test pool. Chosen.

**Why the orchestrator decided it instead of holding it for Sam.** The brief says a defect on a public-API-contract path is flagged when its fix involves a real decision, and merged after the standard review when it is unambiguous and safe. The wanted behaviour is stated in `PLAN.md`. The pool setting changes nothing where the process zone is UTC, which is the shipped configuration. The choice among the three is about mechanism, and only one of them makes the whole API right.

**Conditions given to the `api` session** (10:08 UTC): its own pull request under TDD; a test that requires a scanned `timestamptz` to be in UTC and fails on a UTC host too; a list of every place in production code that could depend on scanned times being local (schedules in an org's zone, retention cut-offs, calendar-day comparisons), with Astra asked the same and asked whether any query path bypasses the codec setting (if sqlc's generated code does, the session stops and reports); whole-package runs of six packages on this host; no existing `.UTC()` removed. It changes one line each in `cmd/cvert-ops/main.go` (draft PR #594 changes another line of that file; a test merge must be clean) and `internal/testutil/postgres.go`.

**Outcome.** PR #604, merged at 10:35 UTC on 2026-12-25 as `8cc57416`. `store.ScanTimestampsInUTC` registers a `timestamptz` codec that scans into UTC on every connection of a pool; `newPool` and testutil's `openPool` call it. The stop condition did not trigger: sqlc's generated code reads through `database/sql` on the same pool and is covered, and a test checks that path. The SCIM defect was shown by a test: with the process at UTC+9, a group created at 10:14:01Z was reported as 19:14:01Z. The orchestrator read the whole diff and confirmed one production pool and no other connect hook. The full suite passed on dev `8cc57416` on this host at 10:39 UTC (`final-run.md`).

**For Sam's review, what the change does and does not do.**
- On a server whose process zone is UTC, API answers, emails and logs do not change. Scanned times inside the process now have the location `time.UTC` where they had `time.Local`.
- On a server outside UTC: API timestamps end in `Z`; SCIM group `meta.created` and `meta.lastModified` name the right instant; the expiry date in invitation emails is the UTC date; scanned times in log records are written in UTC.
- Not covered: a `timestamptz` inside an array or a range. No production code reads one.
- `internal/api`'s `TestMain` sets the process zone to UTC+9, so CI runs that package outside UTC from now on. Every other package still runs only in the host's zone.
- `ScanTimestampsInUTC` assigns the pool's `AfterConnect`. A later change that needs its own hook must combine the two; replacing it would fail `TestNewPool_ReturnsTimestampsInUTC`.
- No existing `.UTC()` call was removed. The five SCIM lines that write a literal `Z` are unchanged and are now right because the time they format is in UTC.

### D7. Up to four campaign Codex turns at once, when the owning session waits idle (2026-12-14, withdrawn the same hour)

**Withdrawn.** Astra disagreed with the reading of Sam's cap that this decision rests on, and found the slot check was not atomic. The limit is two turns again, reserved atomically. The disagreement is at the top of this file for Sam ("Codex turns at once"). The text below is kept as the record of what was decided and why.

**Decision.** The convention of two Codex turns at once (D2, "Budget") becomes: fewer than two running, start and keep working; two or three running, start but do nothing else until the turn returns; four running, wait. The rule is in `CAMPAIGN.md` section 5.

**Why.** Sam's cap is eight agents in flight, counting Claude sessions and Codex turns. With six Claude sessions, two Codex turns was the safe number if every session kept working. In practice a session that sends work to Astra waits for the answer, and at 07:16 UTC three sessions had a plan or an inventory ready and were queueing for a slot while only three Claude sessions were working. Counting a session that only waits as not in flight, six sessions and four Codex turns stay at or under eight as long as the third and fourth turns belong to sessions that wait.

**Alternatives.** Keep two: rejected, the review queue was the campaign's bottleneck. No limit: rejected, five children and the orchestrator each with a turn in flight and still working would be twelve.

**Made by the orchestrator alone** and put to Astra in the same turn as the two production changes.
