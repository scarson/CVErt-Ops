# DBSC implementation: mid-execution handoff

Written 2026-12-14 at about 06:00 UTC by the session that is executing `dev/plans/2026-12-13-dbsc-implementation-plan.md`, before a context compaction. The same session continues the work afterwards. The earlier handoff, `docs/handoffs/2026-12-14-dbsc-implementation-handoff.md`, covered the start of execution; its guardrails still apply and are not repeated here.

Read these first after compaction, in this order:
1. This document.
2. `dev/plans/2026-12-13-dbsc-implementation-plan.md`, in full. Its Status table and the "Shipped in commit N" note under each task heading record what landed and every deviation. "Risks to watch during execution" records a known limitation found in review.
3. `docs/development/dbsc-local-testing.md` (uncommitted; Task 12's runbook) before Task 14.
4. The current code of `internal/api/dbsc.go`, `internal/auth/dbsc.go` and `internal/store/browser_session.go` before briefing a reviewer or fixer on group C.

## Headline state (observed 2026-12-14 at 05:51 UTC)

- **Worktree:** `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b`, on branch `claude/dbsc-implementation`. The branch was created from local `dev` at `3b78ac4f` after Sam fast-forwarded local `dev` to `origin/dev`.
- **Commits on the branch** (local tip `2932edca`). `origin/claude/dbsc-implementation` was at `4656ab49`, so commits 6 and 7 were not pushed yet.

  | Commit | SHA | Plan tasks | Content |
  |---|---|---|---|
  | 1 | `911ad3f9` | 1, 2, 4 | Migrations 000071–000073, `CreateBrowserSession`, `RefreshBrowserSession`, the `sid` claim |
  | 2 | `a899660a` | 3 | Store DBSC operations |
  | 3 | `0411b15b` | 5 | `/auth/refresh` on `RefreshBrowserSession` |
  | 4 | `2de42359` | 7 | Sign-in and logout end sessions, plus the group B review fixes |
  | 5 | `4656ab49` | 6 | Proof verification |
  | 6 | `785880b5` | 8 | Registration offer and endpoint |
  | 7 | `2932edca` | 9 | DBSC refresh endpoint |

- **Uncommitted in the worktree:**
  - Task 10, which becomes commit 8. Files: `internal/api/server.go` routes, `middleware_csrf.go`, `internal/config`, `internal/metrics/dbsc.go`, `.env.example`, `docs/deployment/getting-started.md`, `docker/compose.prod.yml`, the inventories and tests. Its spec review passed.
  - Task 12, which becomes commit 10. Files: `scripts/dev-tls-cert.sh`, `docs/development/dbsc-local-testing.md`, `web/vite.config.ts`, `.gitignore`, the `CLAUDE.md` Dev Startup line. Its V10 passed.
  - The group C security and protocol fixes, still being made when this was written (see "In flight").
  - Plan edits (the metric name in Task 10).
  - This handoff and the renamed implementation-log entries.
- **Docker** answered. No test run was in progress when this was written.

## In flight when this was written

**The group C security and protocol fixer, a background subagent.** It was dispatched with 11 changes; its progress file is `C:\Users\Sam\AppData\Local\Temp\claude\s\015807163766\scratchpad\progress-groupC-fixesA.md`. Its changes:
1. Registration requires the session's refresh cookie. `RegisterDBSCKey` checks the token under the lock: it must belong to the session and be unused, or used within the 30-second grace window. This closes a hole the security review found: a stolen access cookie could read the challenge from `/auth/me`, register the thief's key, and become a renewable session that also retires the victim's refresh tokens.
2. An invalid proof terminates the browser's session and writes `auth.dbsc_proof_invalid`, but no longer ends the server session. `invalid_proof` is removed from 000071's `end_reason` CHECK.
3. The newer-session rule runs only after a valid proof.
4. Registration refuses (400) when the request carries a newer, live session's access cookie.
5. Every accepted refresh clears the refresh cookie, not only the confirming one.
6. The audience is built from `EXTERNAL_URL` with any trailing `/` trimmed. An `aud` mismatch is a configuration error, answered 503 with an ERROR log, through a distinguishable `auth.ErrDBSCAudience`.
7. RSA keys are limited to a modulus of at most 4096 bits, and `e` must be 65537.
8. Only canonical JWK members are stored.
9. Dedicated DBSC rate limits replace the shared auth limiter: per IP for both endpoints at 300 per minute, burst 100; per session for refresh at 1 per 10 s, burst 10.
10. `dbsc_enabled` appears in the admin config endpoint.
11. The `COOKIE_SECURE` caveat is documented with `DBSC_ENABLED`.

It was told to finish by running the whole `./migrations`, `./internal/store` and `./internal/api` packages, plus `./internal/auth`, `./internal/config` and `./internal/metrics`, and lint.

**If it reported (the normal case):** read its report, then run the next steps below. **If the report is missing after compaction:** look at its progress file and at `git diff`. Do not dispatch a second fixer onto the same files while it may still be running.

## Next steps, in order

1. **Fixer B, the group C test-quality items.** Send these to a fresh fixer after fixer A. The brief was not dispatched yet, so this list is the only copy. Line numbers are from before fixer A.
   - **Important:**
     - `TestDBSCRefresh_SignInDuringConfirmation` ends the session with hand-written SQL. Use `generated.New(tx).EndBrowserSession` and `RetireSessionRefreshTokens` instead.
     - Add store-error tests answering 503 for `EndBrowserSession` in the newer-session step (now after verification) and for the `user_state` end inside `RenewDBSCSession`. Use the `test_refuse_end` constraint and capture the ERROR log.
     - The newer-session rule must be tested on the signed refresh path. Fixer A item 3 should already cover this; verify it.
   - **Minor:**
     - Deadline tests: assert that the elapsed time is at least `srv.dbscDeadline`, and that the log contains `context deadline exceeded`.
     - `NewerSessionCookieEndsRefreshingSession`: backdate the older session's `created_at` with SQL. Two separate `time.Now()` readings are not guaranteed to be ordered on this host.
     - `TestDBSCRegister_ReusedChallenge` cannot tell its two refusal causes apart. Move `dbsc_registered_at` back past the lapse before the reuse.
     - Add tests for untested branches: `DBSCKeyChanged` answering 403 with a fresh challenge (lock-wait technique), an idle-expired session at the API level, and the `Sec-Fetch-Site` check running before the rate limit (drain the limiter, send a cross-site request, expect 400).
     - Log assertions should filter records by `session_id`, not read the whole buffer.
     - `TestDBSCRefresh_LogsNoSecrets` should also check the registration challenge and the registration proof.
     - `TestMe_OffersRegistration`: the second call stores no new challenge row.
     - `internal/auth/dbsc_test.go`:
       - private members as a table over all seven (`d p q dp dq qi oth`);
       - acceptance boundaries: `e = 65537`, an 8192-byte token, and 4096 bits after fixer A;
       - error substrings "not supported" instead of "kty" and "crv".
     - `dbscBrowser.recordChallenge`: record a challenge only when it names the browser's own session, or when the browser has none yet.
2. **Group C review rounds 2 and 3.** Round 2 verifies fixers A and B and takes a fresh look at the registration refresh-cookie check, the rate limiters and the moved newer-session rule. Round 3 is a fresh read. Minor findings go to the same fixer through `SendMessage`.
3. **V8, extended.** Write a script like V4. Run `go build`, `go vet`, the whole `./migrations`, `./internal/store` and `./internal/api` packages, `./internal/auth`, `./internal/config`, `./internal/metrics` and `./internal/secure`, golangci-lint, and `npm run type-check`.
4. **Update the Task 12 runbook** (`docs/development/dbsc-local-testing.md`) for fixer A's behaviour changes: registration sends the refresh cookie and refuses without it; every accepted refresh clears the refresh cookie; an invalid proof terminates without ending the server session; the newer-session rule follows a valid proof; the dedicated rate limits.
5. **Commit 8:** Task 10 plus the group C fixes, with the plan's Status row and a "Shipped" note for Task 10, the group C changes recorded under Tasks 8, 9 and 10, and an implementation-log entry.
   - Stage by path. Task 12's files must not go into commit 8: `scripts/`, `docs/development/`, `web/vite.config.ts`, `.gitignore` and `CLAUDE.md`.
   - Then push.
6. **Task 11, retention.** Commit 9, verified by V9. It touches `internal/store/queries/retention.sql`, runs `sqlc generate`, and changes `internal/retention/runner.go`. Note that the CHECK on `end_reason` no longer includes `invalid_proof`.
7. **Commit 10, Task 12.** Its files are ready apart from the runbook update in step 4.
8. **Task 13, documentation.** Commit 11 covers PLAN.md §7.1, Appendix A and B, `dev/deferred-features.md` §14, new AUTH entries in `dev/implementation-pitfalls.md`, and the line in the design spike. Include this session's decisions:
   - registration requires the refresh cookie;
   - an invalid proof does not end the server session;
   - the newer-session rule follows a valid proof;
   - cross-site provider starts bounce to the app;
   - the dedicated rate limits;
   - DB-19 (the migration runner sends each statement in autocommit; already corrected in commit 1).
9. **Task 14, browser verification**, headless Chrome and Edge with scratch profiles. Follow the runbook, append the results section to `dev/plans/2026-12-13-dbsc-prototype-results.md`, and record every item not observed. Then the group D batch review (Tasks 11–14, three rounds), V12 (full Go and frontend suites with `pipefail`; read both logs), and commit 12.
10. **Finish.**
    - Up to three codex `gpt-6.3-astra` rounds on the whole branch, in one new codex session, phrased defensively ("critical correctness review of the DBSC session binding").
    - Then a PR to `dev`. Merge it without asking: PRs into `dev` have no CI.
    - Then report to Sam, using the list under "For Sam's report" below.

## How this session runs the plan

These working rules are not written down elsewhere.

- **Implementers.** One implementer subagent per task, dispatched in the background. It reads named plan line ranges rather than receiving pasted text, a deliberate deviation that saves the orchestrator's context.
  - Every implementer is told: targeted tests only, git commands alone, never commit, and to write progress to `progress-<task>.md` in the scratchpad.
  - Small follow-up fixes go to the same agent through `SendMessage`, which keeps its context.
- **Spec review.** After each task, a read-only reviewer that does not trust the implementer's report.
- **Group batch review.** It runs when the group's last task is done.
  - Round 1 is three parallel reviewers: correctness and concurrency (or protocol); test quality against `dev/testing-pitfalls.md`; security plus the plan's "Plan review record" weak spots.
  - Then one fixer for all findings.
  - Round 2 verifies the fixes and takes a fresh look.
  - Round 3 is a fresh read of the whole change.
- **Docker discipline.** Reviewers are told not to run Docker tests while a verification script runs. The orchestrator never edits Go source while a test script compiles; it waits and then applies comment-only fixes itself.
- **IDE diagnostics are often stale.** gopls does not reload regenerated sqlc code, and edits are made by agents mid-run. Trust `go build` and `go vet`, never the diagnostics shown in the conversation.
- **Commit staging.** Always by path, after `git status --short`. The "LF will be replaced by CRLF" warnings are expected, because the repository stores LF.
- **Implementation-log names.** Use the UTC time from `date -u`, never a guess. Entries for commits 2 to 7 were first named with guessed future times; this handoff renames them to their commits' UTC times.
- **Verification beyond the V blocks.** The V blocks run less than the commits change; review found this for V1 and V4. Before each commit, run the whole package of every changed package, plus lint and type-check when the frontend schema changed.

## Seams

- **Fixer A and Task 12's runbook.** The runbook was written before fixer A changed the wire behaviour, so update it before commit 10 (step 4).
- **Fixer A edits shipped code.** Its changes touch code from commits 6 and 7 (Tasks 8 and 9) and migration 000071 from commit 1. They land in commit 8 with Task 10. That is acceptable because nothing has merged yet. The plan's notes for Tasks 8 and 9 must describe the final behaviour.
- **The explainer artifact.** It was published for Sam at https://claude.ai/artifact/KyMLkPtsZhjQ3s6JNgfg1y (slug `99a2aea9-393f-4bc9-a261-7ee463eff6f4`, from the scratchpad copy `C:\Users\Sam\AppData\Local\Temp\claude\s\015807163766\scratchpad\dbsc-explainer\index.html`). It shows the plan's original behaviour. After implementation, update it for:
  - registration requiring the refresh cookie;
  - refresh-cookie clearing on every renewal;
  - an invalid proof not ending the server session;
  - the newer-session rule following a valid proof;
  - the dedicated rate limits.

  Republish with `edit_version`, or `publish_files` with the slug.
- **Retention (Task 11).** It must run after fixer A, because the `end_reason` CHECK changes.

## For Sam's report

The working copy of this list is `followups-for-report.md` in the session scratchpad; this is its durable copy.

**Decisions for Sam:**
1. **XSS persistence.** Same-origin script can read the registration challenge from the `/auth/me` fetch, create an exportable WebCrypto key, register it, and renew the session from another machine.
   - Fix option: offer registration only on navigation responses (`Sec-Fetch-Mode: navigate`, for example the SPA's `index.html`), whose headers script cannot read.
   - That changes Task 8's design, with a database write per navigation.
   - Not done. Resolved on 2026-12-27 another way: the registration endpoint refuses a request whose `Sec-Fetch-Mode` is not `no-cors`, which script cannot send with a proof (PLAN.md §7.1, Registration).
2. **Changed from the plan, and reversible:**
   - An invalid proof terminates the browser's session without ending the server session.
   - The newer-session rule runs only after a valid proof.
   - Registration requires the session's refresh cookie.
   - Dedicated DBSC rate limits replace the shared auth limiter.
   - A cross-site provider start carrying a session cookie redirects to the app instead of ending the session.

**Known limitations and follow-ups:**
3. **A transient refresh failure at logout leaves the session alive.** If Chrome's refresh fails while it holds a sign-in or logout, the request arrives without the expired access cookie.
   - Sign-in is covered by the newer-session rule.
   - Logout ends nothing, so the old session renews.
   - Fixing it needs a longer-lived cookie that names the session.
   - Recorded in the plan's "Risks to watch".
4. **A refresh-cookie-only logout bypasses `csrfProtect`.** This predates this work. A same-site sibling subdomain could post a sign-out.
5. **Sign-in ignores the refresh cookie, while logout uses it.** In a browser without DBSC whose access cookie has expired, signing in as user B leaves A's session live until its 7-day idle expiry. This is not a regression.
6. **The cross-site start check cannot stop two cases:** browsers that send no `Sec-Fetch-Site`, and links opened from desktop applications, which arrive as `none`.
7. **The refresh handler's store-error log names `user_id`** from the verified refresh token. This is an accepted deviation.
8. **Late cookies.** A refresh response that arrives after logout can leave a working access cookie of the ended session until it expires. This is a plan risk, documented on `logoutHandler`.
9. **Uncaptured warnings in API tests (pre-existing).** Every API test that calls `doRegister` prints an uncaptured `WARN send-verification: SMTP not configured`, against CLAUDE.md's pristine-output rule.
10. **Registration refusals (400) are not logged.** The metric counts them.
11. **A session UUID is enough to end a session.** Anyone who knows one can end it through the newer-session rule with their own newer cookie. After fixer A this needs a valid proof of the refreshing session; check that after fixer A lands.
12. **`GetRefreshToken` queries through `s.q`** instead of a transaction helper. This predates this work, and the plan says to leave it.
13. **Every Task 14 item recorded as not observed.**

## Review of this handoff

Each round was run against the draft. Findings were applied, and the final pass found nothing further.
- **Round 1, naive fresh agent (2 applied):** added the SHA table with the content of each commit, and the files to stage or exclude for commit 8.
- **Round 2, recency bias (2 applied):** added the explainer artifact's need for updating, and the corrected implementation-log names.
- **Round 3, seams (2 applied):** added the runbook versus fixer A ordering, and retention's dependency on the `end_reason` CHECK.
- **Round 4, operational guardrails (1 applied):** wrote down the review-loop and staging rules ("How this session runs the plan").
- **Round 5, loss-averse (2 applied):** moved fixer B's test list and the report list into this durable document. Before this, the first lived only in the conversation and the second only in the scratchpad.
- **Round 6, an orchestrator handing off to itself mid-flight with a live background agent (session-specific) (1 applied):** said what to do if fixer A's report is missing after compaction, and not to dispatch a second fixer onto its files.
- **Full pass:** no further material findings.

## Continuation prompt

```
# CVErt Ops: continue the DBSC plan orchestration (group C fixes onward)

0. Ground yourself first. The state below was observed 2026-12-14 05:51 UTC.
   Check before acting; live state wins over this text, and moved state
   usually means work landed, not a reason to redo it. Stop and ask if it
   moved in a way this does not explain.
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b  branch claude/dbsc-implementation  local tip 2932edca (commit 7); origin at 4656ab49
   tree   uncommitted: Task 10 (commit 8), Task 12 (commit 10), group C fixer A changes, plan edits, this handoff
   agent  group C security/protocol fixer (background) — running; progress file in the session scratchpad progress-groupC-fixesA.md
   PR     none yet for this branch
1. Re-read docs/handoffs/2026-12-14-dbsc-implementation-handoff-2.md, then all of
   dev/plans/2026-12-13-dbsc-implementation-plan.md.
2. When fixer A has reported: dispatch fixer B (list in the handoff), then group C
   review rounds 2 and 3, extended V8, runbook update, commit 8 (stage by path;
   Task 12 files excluded), push.
3. Then Task 11 (commit 9), Task 12 (commit 10), Task 13 (commit 11), Task 14 +
   group D review + V12 (commit 12), up to three codex rounds, PR to dev, merge,
   report to Sam with the handoff's "For Sam's report" list.
```
