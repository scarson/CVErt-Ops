# Handoff 4: DBSC implementation, after Task 14 and the last review group's round 2

The work is the execution of `dev/plans/2026-12-13-dbsc-implementation-plan.md`. The plan adds DBSC (Device Bound Session Credentials), Chrome and Edge's protocol for binding a browser session to a device key. It runs on branch `claude/dbsc-implementation` in worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b`, in the same orchestrating session, which continues after context compaction.

Earlier handoffs still apply, except where this one supersedes them:
- `docs/handoffs/2026-12-14-dbsc-implementation-handoff-2.md` has the working rules, the codex round procedure, the seams, and the first "For Sam's report" list.
- `-handoff-3.md` has additions to that list.

This document carries the full report list forward in "For Sam's report" below, because the scratchpad copy is not durable.

## Read after compaction, in this order

1. This document.
2. `dev/plans/2026-12-13-dbsc-implementation-plan.md`: the Status table, and the shipped notes under Tasks 10 to 13.
3. `docs/handoffs/2026-12-14-dbsc-implementation-handoff-2.md`, sections "Working rules" and the codex procedure (search for "codex").
4. Only if needed: `docs/development/dbsc-local-testing.md` (the runbook) and the results doc's section "Implementation verification, 2026-12-14" in `dev/plans/2026-12-13-dbsc-prototype-results.md`.

## State, observed 2026-12-14 08:37 UTC

- **Branch tip:** `cb0328b9`, pushed (origin had it after the push at about 07:29 UTC). Commits on the branch since handoff-3:
  - `b8c393f0`, commit 9: retention for sessions and challenges.
  - `253446e6`, commit 10: local HTTPS (`scripts/dev-tls-cert.sh`, `web/vite.config.ts`) and the runbook.
  - `cb0328b9`, commit 11: docs (PLAN.md §7.1 "Device-bound sessions (DBSC)", Appendices A and B, §19.1, §21.2, AUTH-27 to AUTH-35, `dev/testing-pitfalls.md` §11, `dev/deferred-features.md` §14).
- **Uncommitted, all of it intended for commit 12:**
  - The fixes from the last review group's rounds 1 and 2 (32 paths: 30 modified, 2 new).
  - The Task 14 results section.
  - The research note and its deferred-features entry.
  - `git status --short` at 08:37 listed exactly these paths:
    - **Code and config:**
      - `internal/api/auth.go`, `auth_mfa.go`, `auth_mfa_test.go`, `auth_password_reset.go`, `auth_session_test.go`, `auth_test.go`, `browser_session_test.go`;
      - `internal/auth/jwt.go`;
      - `internal/retention/runner.go`, `runner_bugfix_test.go`, `runner_test.go`, new `deadline_internal_test.go`;
      - `internal/store/auth.go`, `retention_test.go`;
      - `openapi.json`, `web/src/lib/api/schema.d.ts`;
      - `scripts/dev-tls-cert.sh`, `web/vite.config.ts`, `web/vitest.config.ts`;
      - `docker/compose.yml`, `docker/compose_test.go`;
      - `deploy/grafana/alerts.yml`, `deploy/grafana/dashboards/system-overview.json`.
    - **Docs:**
      - `PLAN.md`, `dev/deferred-features.md`, `dev/implementation-pitfalls.md`, `dev/testing-pitfalls.md`;
      - `dev/plans/2026-12-13-dbsc-implementation-plan.md`, `dev/plans/2026-12-13-dbsc-prototype-results.md`;
      - `dev/implementation-log/2026-12-14T0715Z-dbsc-commit-9-retention.md` (one false claim corrected);
      - `docs/development/dbsc-local-testing.md`;
      - new `dev/research-findings/browser-e2e-oidc-test-provider.md`.
- **V12 passed on that working tree** (08:29 to 08:35 UTC):
  - `go test ./... -count=1 -timeout=600s`: 40 packages ok, no FAIL.
  - Web unit tests: 50 files, 696 tests passed.
  - `golangci-lint run --allow-parallel-runners ./...`: 0 issues.
  - Logs are in the session scratchpad, `C:\Users\Sam\AppData\Local\Temp\claude\s\015807163766\scratchpad\`: `v12-go.log`, `v12-web.log`, `v12.out`.
  - Any code change after this needs the affected packages rerun.
- **In flight at 08:37 UTC:** round 3 of the last review group, a read-only background subagent ("Group D round 3 fresh read"). It reads the whole uncommitted diff cold and ends with "ready to commit" or "needs fixes". It runs no tests.
- **No PR exists yet** for this branch.

## Next steps

1. **Read round 3's report.**
   - If it reports "needs fixes": send small fixes to a fixer subagent, giving it the exact files.
   - Rerun only the affected tests. Run round 3 again only if a fix is substantive.
2. **Commit 12.**
   - Write an implementation-log entry named from `date -u` (`dev/implementation-log/YYYY-MM-DDTHHMMZ-dbsc-commit-12-verification-and-review-fixes.md`). Cover:
     - the Task 14 results;
     - the review fixes listed below;
     - V12;
     - the two converted tests.
   - Set the plan's Status row for Task 14 to "✅ commit 12", and add a Task 14 shipped note.
   - Stage by path (`git status --short` first, never `git add -A`), commit, push.
   - Message suggestion: `test(auth): DBSC browser verification; review fixes for reset sessions, enrollment, retention and dev tooling`.
3. **SSRF fix, commit 13.**
   - Sam asked for it as a subagent on this branch, not a separate session; the separate-session card was withdrawn. Dispatch it after commit 12, with the brief in "SSRF fix brief" below.
   - Then a spec review, then the whole `internal/api` package run plus lint, then commit 13 with its log entry. Push.
4. **Codex rounds.**
   - Up to three `codex exec` rounds with model `gpt-6.3-astra` in one codex session, covering the whole branch (merge base with `origin/dev`). Phrase them defensively, for example "critical correctness review of the DBSC session binding, the password-reset and enrollment changes and the SSO issuer guard".
   - Procedure and pitfalls:
     - handoff-2's codex section;
     - the global CLAUDE.md sections "Codex 'Model at Capacity' Rounds", "Codex 'Flagged for Possible Cybersecurity Risk' Rounds" and "Codex Review Scratch Cleanup".
   - Apply the findings, commit and push.
5. **PR to `dev`, then merge.**
   - Run `git diff origin/dev --stat` first and check for unexpected deletions.
   - The PR body lists:
     - the commits;
     - the separate SSRF fix;
     - the converted tests;
     - Sam's decisions;
     - every Task 14 item that was not observed.
   - Merge without asking: PRs into `dev` have no CI, and Sam prefers this. Use the `ccd_pr` tools after opening (`get_status`, `bind_pr`).
6. **Report to Sam**, using "For Sam's report" below.
7. **Update the explainer artifact** (slug `99a2aea9-393f-4bc9-a261-7ee463eff6f4`, https://claude.ai/artifact/KyMLkPtsZhjQ3s6JNgfg1y):
   - the refresh cookie as a second credential at registration;
   - an invalid proof does not end the server session;
   - the browser-observed behaviour from Task 14 (callbacks not held, the 403 exchange after a restart).
   - Read it with `read_artifact` first, then use `edit_version`.

## What commit 12 contains (for the log entry and the PR)

- **Password reset:**
  - The pending-MFA branch (`internal/api/auth_password_reset.go`, about lines 308-317) ends the browser session the access cookie names (reason `sign_in`) before issuing the pending token. It runs after the password update.
  - Tests: `TestResetPassword_PendingStepEndsEarlierSession` and `TestResetPassword_PendingEndSessionFails_500`.
  - This closed a cross-account MFA enrollment: with DBSC, Chrome could renew the earlier user's session after the cookies were cleared.
- **MFA enrollment:**
  - `resolveEnrollmentUserID` (`internal/api/auth_mfa.go`) refuses, with 401 `pending-session-invalid`, a valid access token and a valid `mfa_enrollment_required` pending token naming different users. Tests: `TestEnrollment_RefusesAccessAndPendingTokensOfDifferentUsers`.
  - Two existing tests were converted on purpose, because they asserted the old silent fallback:
    - `TestTOTPSetup_IgnoresAnotherUsersPendingToken` became `TestTOTPSetup_RefusesAnotherUsersPendingToken`;
    - `TestEnrollmentConfirm_IgnoresOtherUsersPendingToken` was replaced by the table test.
- **Retention:**
  - The challenge cutoff is the run's start minus 1 minute.
  - The deadline check is `!r.now().Before(deadline)`, which fixes a flaky test on Windows, where the monotonic clock ticks every 0.5 to 15.6 ms.
  - Runner tests log to a local logger and are parallel again.
  - The 24-hour session window and more store cases are pinned.
- **Dev tooling:**
  - The script reports a missing or failing `openssl`, makes the certificate `CA:FALSE` with `serverAuth`, and uses `"$CERT_FILE"`.
  - The Vite variables are named `DEV_HTTPS_CERT` and `DEV_HTTPS_KEY`, because a `VITE_` prefix reaches `import.meta.env`. They are read only for the dev server (not for Vitest, which sets `VITEST`, or for preview), and paths are resolved from `web/`.
  - `web/vitest.config.ts` uses the callback form.
- **Ops:**
  - Grafana alert `DBSCRefreshTemporaryFailures`: refresh outcome `temporary` above 50% over 5 minutes, for 10 minutes. Checked with promtool, which is not in the repo.
  - Panel "DBSC Requests by Outcome".
  - `DBSC_ENABLED` passed in `docker/compose.yml`, with `TestComposeCarriesDBSCEnabled`.
- **Comments:** stale "logout-all" mentions are corrected in `internal/api/auth.go`, `internal/store/auth.go`, `internal/auth/jwt.go` and `auth_test.go`. The `pendingSessionUser` comment is corrected.
- **Docs:**
  - The runbook gained:
    - safety warnings (debugging port, SPKI pin, real accounts);
    - a profile per run;
    - platforms, including macOS;
    - `NoSessionMatch`;
    - which Vite paths are in scope;
    - the shared sign-in limiter;
    - the challenge lost on a browser restart;
    - disambiguated step references.
  - PLAN.md §7.1 and §7.4 describe the reset and enrollment rules and name the alert.
  - AUTH-36 covers handing the browser to another identity; its rule is narrowed to MFA enrollment. The pitfall total is 180.
  - The plan's Task 11 and Task 12 shipped notes are updated.
  - New: `dev/research-findings/browser-e2e-oidc-test-provider.md` (test OIDC providers for a future browser suite; navikt/mock-oauth2-server recommended) and `dev/deferred-features.md` §16.
- **Task 14 results:** section "Implementation verification, 2026-12-14" in the results doc. See "Task 14 summary" below.

## SSRF fix brief (dispatch after commit 12)

Give the subagent this brief, the project CLAUDE.md, and the worktree path. It works on this branch and does not commit.

- **The problem:**
  - `getOIDCProvider` (`internal/api/oauth_oidc.go`, about line 32) calls `oidc.NewProvider(ctx, issuerURL)` with Go's default HTTP client.
  - The issuer URL comes from an org's SSO connection (`internal/api/sso.go`; create about line 137, update about line 311), whose only check is that it is not empty.
  - So an enterprise-tier org owner can make the server fetch any loopback or internal address, with redirects followed. The JWKS and token requests then go wherever discovery points.
  - The provider cache (`srv.oidcProviders`) has no bound.
  - Outbound webhooks already use `doyensec/safeurl`; that is the pattern to follow.
- **The fix:**
  1. Validate `issuer_url` on create and update: `https`, absolute, with a host and no userinfo. Answer 422 with a field error, in the style of `sso.go`.
  2. Send every SSO outbound request through a safeurl-guarded client with redirects off and a timeout. That covers discovery, JWKS, token and userinfo if used: pass the client with `oidc.ClientContext`, and to the oauth2 exchange through the `oauth2.HTTPClient` context key. Reuse or share the webhook client constructor.
  3. Give tests an allowance for loopback, because `internal/testutil/mock_oidc.go` serves on `httptest`. It must be test-only, following what the webhook tests do, and production configuration must not be able to switch it on.
  4. Bound the cache if that is cheap; otherwise add an entry to `dev/deferred-features.md`.
- **TDD:** failing tests first, for:
  - an `http` issuer;
  - a loopback or private issuer at create and at sign-in start;
  - discovery naming a private `token_endpoint`.
  Existing OIDC tests must still pass.
- **Finish:**
  - Run the whole `internal/api` package and lint. Regenerate the OpenAPI artifacts if a response changes.
  - Add a pitfall entry if none covers the SSO issuer.
  - Run a `/security-review` on the change.
- Fixing the SSRF ends the loopback-issuer setup the Task 14 follow-up used. The research note already says a browser suite would then need the test-only allowance.

## Task 14 summary (for the report)

- **Run:** 07:21 to 07:49 UTC, plus a follow-up from 08:08 to 08:17 UTC. Chrome 158.0.8127.109 and Edge 159.0.4402.55, headless, a scratch profile per item, a scratch Postgres container.
- **The follow-up** built from a `git archive` export of `cb0328b9`, so the fixers' edits in the worktree could not affect it.
- **Observed:**
  - all 8 plan items, plus Edge registration and refresh;
  - renewals in the last 120 s of each cookie's life;
  - RS256 registration and refresh, the first RS256 refresh seen on this host;
  - the newer-session rule as it happens in real use;
  - logout with an expired cookie;
  - renewal before confirmation through DBSC;
  - a server restart, and a forced 503 that Chrome treated as temporary.
- **OIDC sign-in through a local provider on `127.0.0.1`** (cross-site from `localhost`):
  - the start ended the earlier session (`sign_in`);
  - callbacks in both shapes: an uninterrupted redirect (initiator `other`, `Sec-Fetch-Site: none`), and a page click (`cross-site`);
  - Chrome held neither callback for a refresh, and neither carried the old access cookie. The design does not depend on this.
- **The 403 challenge exchange:**
  - a proof for an unknown challenge got 403 with a fresh challenge, then 200;
  - after a browser restart Chrome had no cached challenge, so the refresh carried no proof, got 403, then 200.
- **Not observed:**
  - the GitHub and Google callbacks (real provider credentials are not allowed);
  - a real provider's own sign-in and consent pages;
  - an idle page not renewing;
  - which cookie a late background refresh carried;
  - concurrent refreshes from two tabs (the SPA serializes them).
- **Logs:** `C:\Users\Sam\AppData\Local\Temp\claude\s\015807163766\scratchpad\dbsc-verify\` (not durable). The toolsmith added `mock-oidc-idp` and `http-tap` to the shared tools catalog.
- **No server bug** was found by the browser run.

## For Sam's report (complete list, superseding the scratchpad copy)

### Decisions for Sam

1. **XSS persistence through the `/auth/me` offer.** Same-origin XSS can read the registration challenge, register an exportable WebCrypto key, and renew the session from another machine. The option is to offer registration only on navigation responses (`Sec-Fetch-Mode: navigate`), whose headers script cannot read. It changes Task 8's design. Not done. Resolved on 2026-12-27 another way: the registration endpoint refuses a request whose `Sec-Fetch-Mode` is not `no-cors`, which script cannot send with a proof (PLAN.md §7.1, Registration).
2. **Reversible changes from the plan**, made in review:
   - an invalid proof terminates the browser's session but does not end the server session;
   - the newer-session rule applies only after a valid proof consumes a challenge;
   - registration requires the session's refresh cookie;
   - DBSC has its own rate limiters;
   - a cross-site provider start that carries a session cookie is redirected to the app instead of ending the session.
3. **Change-password consistency.** `changePasswordHandler` (`internal/api/auth.go`, about 870-881) still lets a valid access token win over a valid `password_reset` pending token of another user (`TestChangePassword_IgnoresAnotherUsersPendingToken` expects 422). The harm is low, because the current password is required. Enrollment refuses the same mix. The option is to refuse here too, which is a behaviour change. AUTH-36 was narrowed to enrollment.
4. **Converted tests.** Two tests that asserted the cross-account enrollment fallback were converted on purpose (listed under commit 12). They were not deleted.

### Limitations and pre-existing issues

- **Transient refresh failure during sign-in or logout.** Chrome then sends the request without the expired access cookie. Sign-in is covered by the newer-session rule. A confirmed session's logout ends nothing, and the session renews. A fix needs a longer-lived cookie that names the session.
- **Late cookies.** A refresh response after logout can leave a working access cookie of the ended session until it expires, at most 10 minutes.
- **Pre-existing:** a logout carrying only a refresh cookie is exempt from `csrfProtect`, so a same-site sibling subdomain could post a sign-out.
- **Sign-in ignores the refresh cookie** (logout uses it). In a browser without DBSC whose access cookie has expired, signing in as user B leaves user A's session live until its 7-day idle expiry. Not a regression.
- **The cross-site provider-start guard** cannot stop browsers that omit `Sec-Fetch-Site`, or links opened from desktop apps (`none`).
- **The store-error log in `refreshHandler`** names the `user_id` from the verified refresh token (an accepted deviation).
- **Migrations:** the runner sends each statement in autocommit, so `-- migrate:no-transaction` has no effect. DB-19 was corrected; 000072 uses an explicit `BEGIN`/`COMMIT`; the index is in 000073.
- **Pre-existing:** API tests that call `doRegister` print an uncaptured "SMTP not configured" warning.
- **DBSC registration refusals** (400) are not logged. The metric counts them.
- **Knowing a session UUID.** Anyone who knows a session UUID can still have it ended through the newer-session rule, but only with a valid fresh proof, which needs the session's key, so the practical risk is low. An invalid proof no longer ends the server session. The UUID is reachable only through the victim's own cookies and headers, operator logs, and site-admin events.

### Found and fixed before the PR

- The cross-account MFA enrollment through the password reset's pending branch (commit 12).
- No Grafana alert on the DBSC metric (commit 12).
- The SSRF through the SSO issuer URL, which predates this branch (commit 13, once done; say so if it is not).

### Task 14

The not-observed list is in "Task 14 summary" above. Say that the research note and `dev/deferred-features.md` §16 record how a standing browser suite could close the remaining gaps.

## Working rules carried forward

- One background implementer per task. A spec review after each task. A review group's batch review runs three rounds:
  - round 1: three parallel perspectives;
  - round 2: verification;
  - round 3: a fresh read.
- Send small fixes to the same agent with `SendMessage`.
- Fixers on disjoint file sets may run in parallel. Never edit files while a test script runs on the tree.
- Reviewers run no Docker tests.
- IDE diagnostics go stale after `sqlc` regeneration: trust `go build`, `go vet` and lint.
- Stage by path. LF/CRLF warnings are expected.
- Before each commit, run the whole of every changed package plus lint (and type-check when the OpenAPI schema changed). Run the full suite only at V12, or again before the PR if code changed after V12.
- Never use Sam's own Chrome or Edge profile, or Claude in Chrome. Browsers run headless with scratch profiles, deleted afterwards.
- Run git commands alone in Bash; write scripts and file bodies with the Write tool; run docker and wsl from PowerShell. Pass `--allow-parallel-runners` to every `golangci-lint` run.
- Address Sam as "Sam". Write plain prose, with no working-session shorthand in persistent files.

## Review of this handoff

- **Round 1, fresh agent (2 applied):** the commit 12 file list and the SSRF brief are written in full, because both lived only in the session.
- **Round 2, recency bias (1 applied):** the report list's decisions from early groups (XSS offer, reversible changes) are carried in full. Before, they existed only in the scratchpad and handoff-2.
- **Round 3, seams (2 applied):**
  - The SSRF fix removes the loopback-issuer setup that the research note and the Task 14 follow-up relied on; stated in both places.
  - V12 holds only for the current tree; a change after it needs reruns.
- **Round 4, guardrails (0):** all rules are already in handoff-2, the plan or CLAUDE.md, and are restated above.
- **Round 5, loss-averse (1 applied):** one item in the scratchpad's report list was stale. It said an invalid proof ends a session, which was true before the review changes. It is corrected in the list above.
- **Round 6, security-sensitive work, checking that no review finding was dropped (0):** every finding from the four review reports of this group has a recorded outcome: fixed, narrowed, or listed for Sam.

## Continuation prompt

```
# CVErt Ops: DBSC plan, commit 12 onward

0. Ground yourself before doing anything else. The state below was observed
   at 2026-12-14 08:37 UTC. The world may have moved since; finding that it
   did is the normal case, not an anomaly.

   Answer these before acting, using whatever commands your environment
   provides. An error or an empty result is information, not a malfunction.
   - The repository: what is checked out, what is uncommitted, what is the
     tip, is the tip on the remote?
   - The round 3 review subagent: did it finish, and with what verdict?
   - Is there a PR for this branch?

   Two things those answers do NOT settle: a squash or rebase merge rewrites
   commits, so absence from a target branch is not absence of the work; and a
   PR's state settles only whether that PR merged. When it disagrees with the
   target branch's contents, the contents win.

   Then reconcile: where this text and live state disagree about anything
   volatile, live state is right. Everything else (decisions, rationale,
   seams) still stands. Moved state usually means work landed; that is not a
   reason to redo it. If it moved in a way this does not explain, stop and ask.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b  (clone https://github.com/scarson/CVErt-Ops)  branch claude/dbsc-implementation  tip cb0328b9  (pushed); 32 uncommitted paths intended for commit 12; V12 passed on that tree
   job    round 3 review of the uncommitted diff (background subagent, read-only)  (running at 08:37 UTC)
   PR     none for this branch

1. Read docs/handoffs/2026-12-14-dbsc-implementation-handoff-4.md, then the
   plan's Status table and Task 10-13 notes, then handoff-2's working rules
   and codex procedure.
2. Act on round 3's report: apply fixes if any, rerun only affected tests.
3. Commit 12 (log entry named from date -u; plan Status row for Task 14;
   stage by path), push.
4. Dispatch the SSRF fix subagent with the brief in handoff-4; spec review;
   commit 13; push.
5. Up to three codex gpt-6.3-astra rounds over the branch, phrased
   defensively; apply findings; then the PR to dev and merge without asking;
   then report to Sam with handoff-4's "For Sam's report"; then update the
   explainer artifact.
```
