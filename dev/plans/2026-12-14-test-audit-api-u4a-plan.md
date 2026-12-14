# Test audit API-U4a: test server, request helper and caller helper, piloted on orgs_test.go — plan

**Goal:** Measure whether creating the authenticated caller through the store, instead of registering and logging in over HTTP, makes the `internal/api` tests measurably faster, and remove the duplicated server construction and request code in one file while doing so. The pilot covers `orgs_test.go` only. Its numbers decide units API-U4b to API-U4f.

**Architecture:** A new test helper file in `internal/api` holds three helpers: `newTestServer` (one server builder with options), `doAuthed` (one authenticated request helper: cookie, CSRF header, content type, checked errors) and the caller helpers (`firstUser`, `user`), which reproduce the effects of registration that `orgs_test.go` depends on and sign the access token with the server's own secret and the user's current `token_version`. Two commits: first the server builder and request helper, with the tests still registering and logging in; then the caller helper. The file's tests are timed at the base, after commit 1 and after commit 2.

**Tech Stack:** Go 1.27 `testing`, `internal/testutil`, `internal/auth.IssueAccessToken`, the campaign runner `test-targeted`.

**Source:** fix unit API-U4a in `dev/test-suite-audits/2026-12-14/inventory-internal-api.md` (findings API-5, API-14, API-15; section 3, "Authentication helpers", holds the side-effect table). Orchestrator's instructions of 2026-12-14 (two commits, three timings, per-test side-effect check, break tests for a wrong role, a stale `token_version` and a wrong org).

## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.


## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, `gpt-6.3-astra`, cross-model, turn 6), verdict "revise before execution"; every finding applied as Astra proposed it, and the PR review checks the plan as executed.
**Overall:** Phases 1-3 done; Phase 4 done except the PR review: all five break tests, branch merged with `origin/dev`, setup of two resend tests strengthened (`6d70a198`), lint clean; PR #366 open; Astra PR review (turn 7) done, its corrections applied, waiting for the orchestrator.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Base timing | ✅ Done | — (runs only) | `api-u4a-base-1`, `api-u4a-base-2` at `9c8596bc` |
| 2 — Server builder and request helper (commit 1) | ✅ Committed | `a80f195a` | branch `claude/test-audit-api-u4a`; case sets SAME |
| 3 — Caller helper (commit 2) | ✅ Committed | `7690b4d6` | case sets SAME |
| 4 — Paired timing, break tests, case set, PR | 🚧 PR open | `6d70a198` | 5/5 breaks; case sets SAME on the merged base; PR number in the banner below |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle`: the campaign rules forbid starting Claude subagents (`CAMPAIGN.md` section 11), and the orchestrator assigned plan review to Astra.
- Task 3.1 Step 1: `testCaller.UserID` and `OrgID` are strings (as the registration response carries them), not `uuid.UUID`. The tests compare and build paths from those strings throughout, so the `.String()` conversions in Task 3.2 Step 2 were not needed and every assertion line stayed as it was.
- Task 3.2 Step 2: the conversion was mechanical (one `gawk` command over `orgs_test.go`): the first registration in each test became `s.firstUser`, the others `s.user`, and each login's three lines became the caller's `Token`. The setup statements that ignore errors in `TestResendInvitation_AlreadyAccepted` (acceptance status) and `TestResendInvitation_RequiresAdmin` (membership insert) were not touched by the conversion; they were strengthened afterwards in their own commit, `6d70a198`.
- Phase 4 Step 1: package elapsed is not a usable measure here: the serial `TestCreateInvitation_EmailFailureDoesNotBlock` runs first and carries the shared container start, so it is most of package elapsed. The parallel interval and the converted tests' sum and median are used instead.
- Phase 4 Step 1: four extra runs at `GOMAXPROCS=4 -parallel 4` (CI's 4-vCPU runners give `-parallel` 4), alternating c1, c2, c2, c1, to see whether the saving shows where CPU is scarce.

### Discoveries
- Host load during all timing runs: 59-100 % CPU from other work (Windows Defender `msmpeng` at about 3.7 cores, .NET test hosts and compilers, a backup client). Two base runs of identical code differed by 50 % in package elapsed.
- `auth_test.go:2274-2295` calls `doAcceptInvitation` from worker goroutines; its transport-error path uses `t.Fatalf`, which Go allows only on the test goroutine. Not fixed by this pilot: `doAuthed` keeps that path and also fails with `t.Fatalf` if the request cannot be built, a second path reachable from those goroutines (it cannot fail for the fixed paths these callers send). A follow-up outside this file.

### Results so far (logs in `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/`)

Figures per run: parallel interval (first top-level `cont` to last top-level end), sum and median of the elapsed of the 47 converted parallel tests (the serial email test `TestCreateInvitation_EmailFailureDoesNotBlock` is excluded). Paired runs at the default `-parallel` (24):

| Run | State | Parallel s | Converted sum s | Converted median s | Other DB holders |
|---|---|---|---|---|---|
| pair-1 | c1 | 1.43 | 30.29 | 0.61 | 0 |
| pair-2 | c2 | 2.01 | 42.71 | 0.82 | 1 |
| pair-3 | c2 | 3.83 | 77.37 | 1.49 | 1 |
| pair-4 | c1 | 2.49 | 51.72 | 0.93 | 0 |
| pair-5 | c1 | 2.16 | 43.45 | 0.81 | 0 |
| pair-6 | c2 | 2.17 | 47.39 | 0.80 | 2 |

Medians over the three runs: c1 parallel 2.16 s, sum 43.45 s, median 0.81 s; c2 parallel 2.17 s, sum 47.39 s, median 0.82 s. **No saving was observed at 24 slots.** Competing workloads differed between the two states (the c2 runs overlapped other sessions' DB runs; how much their work overlapped the measured intervals is not established by the logs), so the effect is inconclusive.

At `GOMAXPROCS=4 -parallel 4`:

| Run | State | Parallel s | Converted sum s | Converted median s |
|---|---|---|---|---|
| p4-1 | c1 | 3.13 | 11.57 | 0.24 |
| p4-2 | c2 | 2.29 | 8.11 | 0.17 |
| p4-3 | c2 | 3.22 | 11.60 | 0.24 |
| p4-4 | c1 | 8.99 | 34.14 | 0.66 |

The calmer pair (p4-1, p4-2) shows commit 2 0.84 s (27 %) shorter in the parallel interval and 0.07 s lower in the median per converted test. In p4-4 the host CPU was at 100 %, so that pair is unusable. Reading: one four-slot pair showed about 27 % shorter parallel execution, which needs further measurement under controlled load; nothing here supports a package-wide saving estimate, or a conclusion that removing Argon2 from setup has no value. Single checks: base-1 10.03 s / base-2 15.35 s package, c1 17.19 s, c2 11.94 s (not comparable, different load).

Break tests (each restored with `git checkout -- <file>`): builder option made a no-op → `orgs_test.go:1322: expected 'invitation email failed' warning in logs, got: `; request helper without the CSRF header → `orgs_test.go:193: update org: got 403, want 200`; viewer membership inserted as admin → `orgs_test.go:232: got 200, want 403`; token signed with `TokenVersion-1` → `orgs_test.go:928: accept invitation: got 401, want 200`. `firstUser` returning a random org → `orgs_test.go:135: get org: got 403, want 200` and `orgs_test.go:193: update org: got 403, want 200`.

Case sets: `api-u4a-c1` and `api-u4a-c2` against `api-u4a-base-1`: SAME (58 cases); external callers `api-u4a-callers-c1` and `-c2` against `api-u4a-callers-base`: SAME (37 cases). After merging `origin/dev` (`49caa068`) into the branch: `api-u4a-merged` and `api-u4a-callers-merged`: PASS, SAME against the base runs. The two strengthened resend tests: `api-u4a-resend-setup`, PASS.

Astra PR review (turn 7, at `5de37771`): conversions, caller helpers and shared request helpers confirmed; corrections applied: the timing figures cover 47 tests, not 48; the timing conclusion is qualified; the per-test lines in the PR body are corrected; four stale setup comments in `orgs_test.go` and the `doAuthed` CSRF comment are corrected; `TestResendInvitation_RequiresAdmin` now also requires invitation creation to answer 202 with a decodable, non-empty ID. Checks: `api-u4a-review-fix` (both resend tests) PASS; break `api-u4a-break-resend-create` (invitation role `bogus-role`) → `orgs_test.go:1502: create invitation: got 422, want 202`, restored; lint 0 issues.

## Context the executor needs

**Runner, slots and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs". Branch `claude/test-audit-api-u4a` from `origin/dev`. Check `gh pr list --base dev --state open --json number,title,files` for `orgs_test.go`, the new helper file and the external callers below first.

**Names file.** The 51 top-level tests of `orgs_test.go`: `grep -oE '^func (Test[A-Za-z0-9_]+)' internal/api/orgs_test.go | sed 's/^func //' > C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-u4a-names.txt`. 58 cases with subtests; `TestCreateInvitation_EmailFailureDoesNotBlock` is serial (`CaptureDefaultLog`), the other 50 parallel.

**What registration and login do** (`internal/api/auth.go`): `CreateUser` with the display name derived from the email's local part (`:163-173`); `SetFirstSiteAdmin` (`:183`), a no-op once a site admin exists (`internal/store/queries/auth.sql:73-77`); `BootstrapFirstUserOrg` named `"<display name>'s Organization"`, only when the user count is one, creating the owner membership (`:194`, `internal/store/org.go:96-138`); a verification token and mail (`:203-205`). Login: Argon2 verification, lockout reset, pending sign-in steps, `last_login_at`, a success event, the access-token cookie (signed with `srv.jwtSecret()`, the user's `TokenVersion` and `accessTokenTTL`, `auth.go:31,503-508`, `auth_mfa.go:492-505`) and a refresh-token row and cookie. `RequireAuthenticated` checks the token and the account's enabled and forced-reset state (`middleware_auth.go:69-98`, `internal/store/queries/auth.sql:79-84`); it does not compare token versions. Invitation acceptance checks the token version and compares the caller's stored email with the invitation's (`auth.go:1123-1155`, `auth_mfa.go:1391-1414`).

**External callers of the six shared request helpers** (signatures unchanged; their files are not changed): `ai_test.go`, `saved_searches_test.go` (also `inviteAndLogin`, `:692-718`, used by `ingest_test.go:329`), `audit_integration_test.go`, `scim_admin_test.go`, `auth_test.go`, `org_suspension_test.go`, `disabled_account_test.go`. List the enclosing tests with `rg -n '\b(doCreateOrg|doUpdateMemberRole|doRemoveMember|doCreateInvitation|doGetInvitation|doAcceptInvitation|inviteAndLogin)\(' internal/api -g '*_test.go' -g '!orgs_test.go'` and the enclosing `func Test` names; write them to `runs/api/api-u4a-callers.txt`. Note: `auth_test.go:2274-2295` calls `doAcceptInvitation` from worker goroutines, and its transport-error path uses `t.Fatalf`, which Go restricts to the test goroutine; `doAuthed` keeps that path and adds a checked `t.Fatalf` on request construction, also reachable from those goroutines (see Discoveries). A fix of the concurrent caller is a follow-up outside this file (record it in Discoveries).

## Phase 1 — Base timing

**Execution Status:** ✅ DONE on 2026-12-14 (runs only, at `9c8596bc`; no commit)

Done before the plan review, at `origin/dev` `9c8596bc`, 2026-12-14 07:50 UTC (both DB slots free; host CPU at 92-99 % from other work: Defender, .NET test hosts and compilers, a backup client):

- `api-u4a-base-1`: PASS, 58 cases, package 10.03 s, `WALL` 18.22 s, top-level sum 58.79 s, median 1.07 s, log `20261214T075010Z-api-u4a-base-1.jsonl`.
- `api-u4a-base-2`: PASS, 58 cases, package 15.35 s, `WALL` 20.35 s, top-level sum 99.45 s, median 1.42 s, log `20261214T075028Z-api-u4a-base-2.jsonl`.

The 50 % spread between two runs of identical code is why Phase 4 measures commit 1 against commit 2 in adjacent pairs.

## Phase 2 — Server builder and request helper (commit 1)

**Execution Status:** ✅ COMMITTED at `a80f195a` on 2026-12-14 (branch `claude/test-audit-api-u4a`; no PR yet)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §11 and §16 (the CSRF header rule, errors in setup)

### Task 2.1: The helper file

**Files:** Create `internal/api/testserver_test.go` (package `api`, two ABOUTME lines).

- [ ] **Step 1:** `newTestServer(t *testing.T, db *testutil.TestDB, opts ...func(*config.Config)) *testServer`. Default config as `newRegisterServer`'s (`auth_test.go:95-106`): `JWTSecret: testJWTSecret`, `RegistrationMode: "open"`, `Argon2MaxConcurrent: 5`, `MFAPendingTokenTTL: 5 * time.Minute`, `SSOEncryptionKey: channelEncryptionKeyHex`. Each option edits the config before `NewServer`; the error is checked; `httptest.NewServer(srv.Handler())`; `t.Cleanup(ts.Close)` then `t.Cleanup(srv.Close)`. `testServer{srv, ts, db}`. No event-writer, audit or LLM options.
- [ ] **Step 2:** `doAuthed(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, method, path, body string) *http.Response`: the supplied context; a checked constructor error; the cookie through `requestCookie("access_token", token)` when the token is not empty; `Content-Type: application/json` only when the body is not empty; `X-Requested-By: CVErt-Ops` for every method but GET and HEAD; `ts.Client().Do`; `t.Fatalf` on a transport error, as the helpers do now. The body is sent byte for byte, so malformed input stays malformed. `(s *testServer) do(t, token, method, path, body)` wraps it with `context.Background()`.
- [ ] **Step 3:** Rebuild the 15 request helpers of `orgs_test.go` on `doAuthed`. Contracts to keep for the six that other files call: `doCreateOrg` JSON POST with cookie and CSRF; `doUpdateMemberRole` JSON PATCH with cookie and CSRF; `doRemoveMember` bodyless DELETE with cookie and CSRF; `doCreateInvitation` JSON POST with cookie and CSRF; `doGetInvitation` public GET with no cookie and no CSRF header (pass an empty token); `doAcceptInvitation` bodyless POST with cookie and CSRF. Keep each helper's JSON encoding (`fmt.Sprintf` with `%q`) and the raw helpers' verbatim bodies (`orgs_test.go:1678-1724`). One difference to record in the PR body: a helper called with an empty token now sends no cookie instead of an empty `access_token` cookie; both are refused with 401 by `RequireAuthenticated` (`middleware_auth.go:63-67`).
- [ ] **Step 4:** Replace `newRegisterServer(t, db, "open")` in `orgs_test.go` with `newTestServer(t, db)`. For `TestCreateInvitation_EmailFailureDoesNotBlock` (`orgs_test.go:1398-1414`), the option replaces the whole config with the test's exact values, so `MFAPendingTokenTTL` and `SSOEncryptionKey` stay zero as now: `func(c *config.Config) { *c = config.Config{JWTSecret: "regtestsecret", RegistrationMode: "open", Argon2MaxConcurrent: 5, SMTPHost: "unreachable.invalid", SMTPPort: 9999, SMTPFrom: "test@cvert-ops.test", ExternalURL: "https://app.cvert-ops.test"} }`. Every test keeps its existing registration and login.
- [ ] **Step 5:** Run the 51 names (label `api-u4a-c1`). Expected: PASS; `diff-cases` against `api-u4a-base-1`: `SAME` (58 cases, subtests included). This run is commit 1's first timing sample.
- [ ] **Step 6:** Run the external callers (`api-u4a-callers.txt`, label `api-u4a-callers-c1`). Expected: PASS. (Their before-run, label `api-u4a-callers-base`, is taken in Step 0 below.)
- [ ] **Step 0 (before Step 1):** Run `api-u4a-callers.txt` on the unchanged base (label `api-u4a-callers-base`).
- [ ] **Step 7:** Commit 1: the helper file, `orgs_test.go`, the plan file (first entry into history, banners as they stand) and a log entry.

Do NOT: change any assertion; touch another test file; change `newRegisterServer` or other builders.

## Phase 3 — Caller helper (commit 2)

**Execution Status:** ✅ COMMITTED at `7690b4d6` on 2026-12-14 (branch `claude/test-audit-api-u4a`; no PR yet)

### Task 3.1: Caller helpers

**Files:** `internal/api/testserver_test.go`.

- [ ] **Step 1:** `type testCaller struct { UserID uuid.UUID; Email string; OrgID uuid.UUID; Token string }` (`OrgID` is `uuid.Nil` for a user without an org).
- [ ] **Step 2:** `(s *testServer) firstUser(t *testing.T, email string) testCaller`: `CreateUser(ctx, email, <local part>, "fakehash", 1)` (the `1` is the password-hash version; `"fakehash"` never verifies, `admin_version_test.go:22`), `SetFirstSiteAdmin`, `BootstrapFirstUserOrg(ctx, id, "<local part>'s Organization")`; every store error checked, and the test fails if no org comes back. `(s *testServer) user(t *testing.T, email string) testCaller`: the same `CreateUser`, no org; its doc comment says it assumes `firstUser` already ran (registration would call `SetFirstSiteAdmin` and `BootstrapFirstUserOrg`, both no-ops once a first user and site admin exist).
- [ ] **Step 3:** `(s *testServer) signIn(t *testing.T, userID uuid.UUID) string`: `GetUserByID` (fail on error or nil), then `auth.IssueAccessToken(s.srv.jwtSecret(), userID, int(user.TokenVersion), accessTokenTTL)`. `firstUser` and `user` call it for `Token`.

### Task 3.2: Convert `orgs_test.go`

- [ ] **Step 1:** Keep the real registration and login in `TestCreateOrg_Success`: it asserts that login answers 200 (`orgs_test.go:74-85`). `TestCreateOrg_Unauthenticated` and `TestGetInvitation_NotFound` use neither. Convert the other 48. For each, one line in the PR body: what it relies on (first user and bootstrap org, a later user without an org, a membership the test inserts, an email that must match an invitation) and that it asserts none of the refresh-token row or cookie, `last_login_at`, the verification token or mail, a usable password, the login event, lockout state, login rate limits or session-cookie attributes.
- [ ] **Step 2:** Replace `doRegister` + `doLogin` + `cookieValue(...)` with `s.firstUser` / `s.user` and `caller.Token`; replace `uuid.Parse(reg.UserID)` and `reg.OrgID` with the caller's fields, converting with `.String()` wherever a string is compared or put into a path (for example `orgs_test.go:39,155,169,349,398,1457`). Keep the HTTP creation of additional orgs and the membership inserts (`orgs_test.go:550-628,1157-1186`). Invitations: success and idempotence accept with a Bob who has no membership, the same caller twice in the idempotence test; wrong email keeps Bob as the target and Carol as the accepting caller; already-accepted resend creates Bob after the invitation is issued. Where the existing setup ignores an error, require success when the statement is rewritten (`TestResendInvitation_AlreadyAccepted` acceptance status, `orgs_test.go:1563-1573`; `TestResendInvitation_RequiresAdmin` membership insert, `:1658-1665`), and say so in the PR body as strengthened setup.
- [ ] **Step 3:** `TestCreateInvitation_EmailFailureDoesNotBlock` stays serial; compare `warning["user_id"]` and `warning["org_id"]` with `caller.UserID.String()` and `caller.OrgID.String()`. Its time is reported apart, because it also loses a failed verification-mail attempt to the unreachable host.
- [ ] **Step 4:** Run the 51 names (label `api-u4a-c2`). Expected: PASS; `diff-cases` against `api-u4a-base-1`: `SAME`. Run the external callers (label `api-u4a-callers-c2`): PASS, `diff-cases` against `api-u4a-callers-base`: `SAME`.
- [ ] **Step 5:** Commit 2: the helper file, `orgs_test.go` and a log entry.

## Phase 4 — Paired timing, break tests, case set, PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T08:05Z (branch `claude/test-audit-api-u4a`; Steps 1-3 done, Step 4: lint clean, PR #366 open, Astra PR review done and its corrections applied; waiting for the orchestrator)

- [ ] **Step 1 (paired timing).** The incremental saving of commit 2 is measured against commit 1 in adjacent pairs, because two base runs differed by 50 %. Create two short-path worktrees at commit 1 and commit 2 (`git worktree add C:/w/u4a-c1 <sha1>`, `git worktree add C:/w/u4a-c2 <sha2>`; copy `web/dist` into each), and run the 51 names alternately in the order c1, c2, c2, c1, c1, c2 (labels `api-u4a-pair-<n>-<state>`), recording `test-targeted slots` and the host CPU load before each run. Remove both worktrees afterwards (`git worktree remove`). These six runs measure two different code states in a fixed alternation; they are not reruns of unchanged code. If the orchestrator disallows them, report the single c1 and c2 samples and say the result is inconclusive under this noise.
- [ ] **Step 2 (figures).** Per run: package elapsed (primary), runner `WALL`, the parallel interval (first top-level `cont` to the last top-level terminal event), the sum and median of the 51 top-level elapsed values (`test-targeted timings --log <log> --top 51`). Per state: the median of each figure over its three runs. Saving = `(C1 − C2) / C1` on package elapsed, with the range over the three pairs. Show the 48 converted tests apart from the three unchanged controls (`TestCreateOrg_Success`, `TestCreateOrg_Unauthenticated`, `TestGetInvitation_NotFound`) and from the serial email test. If the pairs disagree in sign or the range spans zero, the result is "inconclusive", stated plainly.
- [ ] **Step 3 (break tests).** Each: change one line, run the named test, quote the failing line, restore the changed file with `git checkout -- <file>`, confirm `git status --short`.
  - **Builder option:** drop the SMTP option from `TestCreateInvitation_EmailFailureDoesNotBlock` (use `newTestServer(t, db)`). Expected: the test fails at "expected 'invitation email failed' warning" (`orgs_test.go:1451-1452`; no SMTP host means no send, `orgs.go:709-713`).
  - **Request helper:** make `doAuthed` skip the `X-Requested-By` header. Run `TestUpdateOrg_AsOwner`. Expected: the 200 assertion fails with 403 (`middleware_csrf.go:30-38`).
  - **Wrong role (authorization fixture):** in `TestUpdateOrg_AsViewer`, insert the membership as `"admin"` in place of `"viewer"` (`orgs_test.go:247`). Expected: the 403 assertion fails with 200.
  - **Stale `token_version`:** make `signIn` use `user.TokenVersion - 1`. Run `TestAcceptInvitation_Success`. Expected: invitation creation still succeeds (Alice's token is also stale, but `RequireAuthenticated` does not compare versions), and acceptance fails its 200 assertion (`auth.go:1127-1132`).
  - **Wrong org:** make `firstUser` return `uuid.New()` as `OrgID`. Run `TestGetOrg_Success` and `TestUpdateOrg_AsOwner`. Expected: each fails with 403 (no membership, `middleware_rbac.go:45-48`).
- [ ] **Step 4:** Lint; commit 3 (this plan's banners and table with the SHAs of commits 1 and 2) with its own log entry; push; PR to `dev` titled `test(api): test server, request and caller helpers, piloted on orgs tests`. Body per `CAMPAIGN.md` section 10 and the orchestrator's items (a) to (d): the timing per state and the saving; the case diffs (orgs tests and external callers); one line per converted test and the three left as they are; the break tests. Astra PR review. Report to the orchestrator with the numbers; do not start API-U4b.
