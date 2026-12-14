# Test audit: drift guard for the API caller helpers — plan

**Goal:** One test that fails when `firstUser` and `user` (`internal/api/testserver_test.go`) stop creating the same state as HTTP registration and login, so tests built on the helpers cannot silently drift from production. A second, separate fix: worker goroutines in `TestAcceptInvitation_ConcurrentAccept` stop reaching `t.Fatalf`.

**Architecture:** Test-only. A new file `internal/api/testserver_registration_test.go` holds `TestCallerHelpersMatchRegistration`, which builds two fresh databases with the same default server config, creates two users in each (HTTP register and login in one, the helpers in the other), and compares the stored state and `GET /api/v1/auth/me`, with explicit expected values as well. In `testserver_test.go`, `doAuthed` is split into a non-fatal `sendAuthed`, which the concurrent-accept goroutines call.

**Tech Stack:** Go 1.27 `testing`, `testutil.NewTestDB`, the store's read methods, the campaign runner `test-targeted`.

**Source:** orchestrator decision D10 (`dev/test-suite-audits/2026-12-14/DECISIONS.md`), items 2 and 4, 2026-12-14; the goroutine issue is an open item in `FINDINGS.md`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, `gpt-6.3-astra`, cross-model, turn 10): "ready to execute after minor corrections, no further round needed"; the corrections are applied
**Overall:** Phases 1-2 committed (`8f4ee259`, `f04ad4c4`, lint fix `0fc7f0ce`, review fix `a514e38d`); Phase 3: PR #383 (https://github.com/scarson/CVErt-Ops/pull/383) open, Astra PR review done and applied, CI pending.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Drift guard | ✅ Committed | `8f4ee259`, `0fc7f0ce`, `a514e38d` | 5/5 breaks fail; race ×3 pass; PR #383 |
| 2 — Concurrent-accept goroutines return errors | ✅ Committed | `f04ad4c4` | 64 names, 96 cases SAME; break fails on the test goroutine |
| 3 — Lint, PR | 🚧 In progress | — | lint 0 issues; PR #383 (https://github.com/scarson/CVErt-Ops/pull/383) |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator (`codex-collab` session `cvert-testaudit-api`), not `plan-review-cycle`: the campaign forbids starting Claude subagents (`CAMPAIGN.md` section 11), and the orchestrator assigned review to Astra.
- PR review (turn 11): the log check counted both sides' records together, and the guard's addresses were used by other tests; it now checks each side after its own setup with `logs.Reset()` between, on the domain `drift-guard.test`, with a fifth break (`api-drift-break-helperlog`, the helpers logging the warning). A malformed returned org ID fails instead of panicking.
- Round 1 (turn 9) changed the design: the guard is serial and captures the registration warnings (`CaptureDefaultLog`) instead of running in parallel with unchecked output; it adds database-local return-value checks, an unfiltered membership count, helper-side `signInSteps`, JSON field-presence checks, a fourth break (`user`'s returned org) and a `sendAuthed` break; Phase 2's selection is every test reaching `doAuthed` (63), not 64 hand-picked names.

### Discoveries
- No drift today: helpers and HTTP registration produce the same stored state and `/auth/me` answers (`api-drift-guard`).
- Lint flagged `fetchMe`'s unused context: `testServer.do` always uses `context.Background()` (`testserver_test.go:128-131`); the guard calls `doAuthed` with its context instead (`0fc7f0ce`).

## Context the executor needs

- **What registration does** (`internal/api/auth.go:155-211`): hashes the password (Argon2id); display name = the request's, else the email's local part; `CreateUser(email, displayName, hash, 1)`; `SetFirstSiteAdmin` (a no-op once a site admin exists, `internal/store/queries/auth.sql:73-77`); `BootstrapFirstUserOrg(userID, displayName + "'s Organization")`, which creates the org and the owner membership only when the user count is one (`internal/store/org.go:96-138`); a verification mail, which is skipped with a warning when `SMTPHost` is empty (`auth_email_verification.go:158-160`), as it is in `newTestServer`'s default config. Login: Argon2 verification, sign-in steps (`signInSteps`, `auth.go:427-491`: `mfa_challenge`, `password_reset`, `mfa_enrollment_required`), cookies, refresh row, `last_login_at`, event.
- **What the helpers do** (`internal/api/testserver_test.go`): `createUser` calls `MustCreateUser(email, localpart, "fakehash", 1)`; `firstUser` adds `SetFirstSiteAdmin` and `BootstrapFirstUserOrg(name + "'s Organization")`, failing if no org comes back; `user` creates the user only; `signIn` signs an access token with the server's secret, the stored `TokenVersion` and `accessTokenTTL`.
- **Reads available:** `Store.GetUserByID` (`generated.User`: `Email`, `DisplayName`, `PasswordHash` (`sql.NullString`), `PasswordHashVersion`, `TokenVersion`, `IsSiteAdmin`, `EmailVerified`, `DisabledAt`, `LockedAt`, `FailedLoginCount`, `ForcePasswordReset`); `Store.GetOrgByID` (`generated.Organization`: `Name`, `Tier`, `SuspendedAt`, `DeletedAt`, `MfaRequiredAll`); `Store.ListOrgMembers(orgID)` (`Role`, `DeactivatedAt`, `ScimExempt`, `UserID`); `Store.ListUserOrgs(userID)` (active memberships only). `GET /api/v1/auth/me` (`auth.go:809-870`) returns `user_id`, `email`, `display_name`, `is_site_admin`, `force_password_reset`, `has_password`, `orgs[]` (`org_id`, `name`, `role`, `suspended`).
- **HTTP helpers:** `doRegister(t, ctx, ts, email, password)` and `doLogin(t, ctx, ts, email, password)` and `cookieValue(resp, name)` in `auth_test.go:34-85`; `doAuthed` in `testserver_test.go`. The login response body carries `pending` (`auth.go:222-228`): it must be empty for a fully signed-in caller.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs"; `codex-collab` takes Codex slots itself; CI must pass every job before the ready line (`CAMPAIGN.md` section 10).
- **Holds:** check `CAMPAIGN.md` section 3 and `gh pr list --base dev --state open --json number,title,files` for `auth_test.go`, `testserver_test.go`, `orgs_test.go` and the new `testserver_registration_test.go` before starting. At 2026-12-14 09:15 UTC none held them.

## Phase 1 — Drift guard

**Execution Status:** ✅ COMMITTED at `8f4ee259` (lint fix `0fc7f0ce`) on 2026-12-14; ships with the Phase 3 PR

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

Files: create `internal/api/testserver_registration_test.go` (ABOUTME lines; `package api`).

Assertion style: every setup error is fatal (`t.Fatalf`), including a nil `GetUserByID` or `GetOrgByID` result, a missing access cookie and a response that does not decode. Field mismatches are `t.Errorf`, so one run reports every drifted field and both the snapshot and `/me` evidence. Close every response body. Never print a token or password hash.

- [x] **Step 1: setup.** `TestCallerHelpersMatchRegistration(t)` is **serial** (no `t.Parallel()`): it calls `logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)` first, because HTTP registration with SMTP unset logs a warning (`auth_email_verification.go:158-160`) and test output must be captured and checked (`CLAUDE.md`, Testing). `CaptureDefaultLog` cannot run in a parallel test (`internal/testutil/logcapture.go:84-93`). This adds one serial test; the PR reports its measured elapsed and whether it carried the shared container's start. Two databases, `dbHTTP := testutil.NewTestDB(t)` and `dbHelper := testutil.NewTestDB(t)`, each with `newTestServer(t, db)` and no options (identical default config). Users `alice@example.com` (first) and `bob@example.com` (second), password `test-password-1234` (registration requires at least 16 characters).
  - HTTP side: `doRegister` Alice then Bob; `doLogin` each. Require 200; decode the body into a struct whose `Pending` field is `*[]string` (or `json.RawMessage`) and require it present, non-null and empty (production writes an empty array, `auth.go:412-418`); require the login body's user ID to equal the registration's; take `access_token` with `cookieValue` and fail if empty.
  - Helper side: `alice := s.firstUser(t, "alice@example.com")`, `bob := s.user(t, "bob@example.com")`; use their `Token`.
- [x] **Step 2: database-local identity checks**, on each side before any ID is discarded: Alice's and Bob's user IDs are valid, distinct UUIDs; `GetUserByID` of each returns the user with exactly the requested email; on the helper side `alice.Email` and `bob.Email` equal the requested addresses; Alice's returned org ID (registration response `org_id`, helper `alice.OrgID`) equals the org of her only membership and the org in her `/me` response (Step 5); Bob's returned org ID is empty on both sides.
- [x] **Step 3: snapshot**, per side, with no IDs, hashes or timestamps: per user `email`, `display_name`, `is_site_admin`, `email_verified`, `disabled` (`DisabledAt.Valid`), `locked` (`LockedAt.Valid`), `force_password_reset`, `token_version`, `password_present` (`PasswordHash.Valid`, as `/me` computes `has_password`, `auth.go:858`), and `membership_count`: an unfiltered `SELECT count(*) FROM org_members WHERE user_id = $1` on the superuser pool (`db.Store.Pool().QueryRow(ctx, q, id).Scan(&count)` with `count int64` and a checked error; pattern at `provider_sign_in_test.go:335-342`), because `ListUserOrgs` and `/me` leave out deactivated memberships and deleted orgs (`internal/store/queries/org.sql:47-54`). Alice's org (`GetOrgByID` of her returned org ID; nil is fatal): `name`, `tier`, `suspended` (`SuspendedAt.Valid`), `deleted` (`DeletedAt.Valid`), `mfa_required_all`. Its members (`ListOrgMembers`, which includes deactivated members): exactly one (any other count is fatal before indexing), whose `UserID` is Alice's ID in that database, with `role`, `active` (`!DeactivatedAt.Valid`), `scim_exempt`. Helper side only: call `s.srv.signInSteps(ctx, storedUser, "")` on each freshly read helper user, require no error and zero pending steps, because the helper never logs in (`auth.go:427-491`; the HTTP side's empty `pending` covers registration). Compare the two snapshots field by field.
- [x] **Step 4: explicit values** on each side, so both drifting together also fails: Alice `email` `alice@example.com`, `display_name` `alice`, site admin true, `membership_count` 1; Bob `email` `bob@example.com`, `display_name` `bob`, site admin false, `membership_count` 0; both `email_verified` false (SMTP unset does not verify, `auth_email_verification.go:145-160`), not disabled, not locked, `force_password_reset` false, `token_version` 1, `password_present` true; org `name` `alice's Organization`, `tier` `free` (column default, `migrations/000025_org_tier.up.sql:1`; the bootstrap insert sets only the name, `internal/store/queries/org.sql:5`), not suspended, not deleted, `mfa_required_all` false; member `role` `owner`, active, `scim_exempt` false.
- [x] **Step 5: `/me`.** `GET /api/v1/auth/me` with each caller's token on its own server (`doAuthed`): 200. Decode into a struct whose boolean fields are `*bool` and whose `orgs` is `*[]meOrg` with `*bool suspended`, and require every field present: `user_id` equal to that database's user ID; `email`; `display_name`; `is_site_admin`; `force_password_reset` false; `has_password` true; `orgs`: Alice exactly one entry (`org_id` her org in that database, `name`, `role` `owner`, `suspended` false), Bob a present, empty array (production builds a non-nil slice, `auth.go:859`). Each field must also equal its own side's stored snapshot and the explicit values of Step 4 (so both responses being wrong the same way fails). Use exported fields with JSON tags. Replace `user_id` and `org_id` with placeholders and compare the two sides' dereferenced values (`reflect.DeepEqual` on value structs, not pointer equality, not JSON bytes).
- [x] **Step 6: log.** The capture holds exactly one record with message `send-verification: SMTP not configured, skipping email` and level `WARN` for each of `alice@example.com` and `bob@example.com` (`logs.JSONRecords(t, "email", <address>)`), from the HTTP side only; the helper side logs nothing for them.
- [x] **Step 7:** Run (label `api-drift-guard`): PASS. `--count 3 --race` once (label `api-drift-guard-race3`).
- [x] **Step 8: break tests**, each with its own label, restored with `git checkout -- internal/api/testserver_test.go` and named with its failure lines in the PR: (a) `api-drift-break-orgname`: in `firstUser` (`testserver_test.go:78`) change `u.DisplayName+"'s Organization"` to `u.DisplayName+" Organization"` → org name mismatch and explicit-value failure; (b) `api-drift-break-siteadmin`: remove the whole checked `SetFirstSiteAdmin` block (`testserver_test.go:75-77`) → Alice's `is_site_admin` differs in the snapshot and in `/me`; (c) `api-drift-break-displayname`: in `createUser` (`testserver_test.go:100-106`) add `displayName = email` immediately before `MustCreateUser`, which keeps the existing variables and the `strings` import used → both display names and the org name differ; (d) `api-drift-break-userorg`: make `user` return a non-empty `OrgID` (for example `uuid.NewString()`) → Bob's returned-org check fails.
- [x] **Step 9:** Commit with a log entry.

Do NOT compare: password hash contents, IDs across databases, timestamps, refresh-token rows, verification-token rows, mail, login events, raw token strings. Do NOT change `firstUser`, `user` or any production code to make the guard pass: a real discrepancy is reported to the orchestrator.

## Phase 2 — Concurrent-accept goroutines return errors

**Execution Status:** ✅ COMMITTED at `f04ad4c4` on 2026-12-14; ships with the Phase 3 PR

Evidence: `TestAcceptInvitation_ConcurrentAccept` (`internal/api/auth_test.go:2243`) calls `doAcceptInvitation` from two goroutines (`:2280-2285`); `doAcceptInvitation` (`orgs_test.go:615-618`) → `doAuthed` (`testserver_test.go:138-160`), which calls `t.Fatalf` on a request-build or transport error. Go allows `t.Fatalf` only on the test goroutine. No other `go func` worker in `internal/api` tests calls a `do*` helper (`rg -n 'go func|\.Go\(' internal/api -g '*_test.go' -A 14`, checked by Astra turn 9).

- [x] **Step 0: before-run** on the committed Phase 1 tree (label `api-drift-sendauthed-before`): every top-level test that reaches `doAuthed`, listed with the source walk below (64 names expected: 50 in `orgs_test.go`, 12 external callers, the new guard, and `TestCreateOrg_Unauthenticated` as an unchanged control, which builds its request directly). The walk writes them to `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-doauthed-names.txt`; run it from the worktree root.

```powershell
@'
from pathlib import Path
import re, collections, sys
calls = {}
for f in Path("internal/api").glob("*_test.go"):
    for m in re.finditer(r"^func (?:\([^\n]*?\) )?(\w+)\(.*?^}", f.read_text(encoding="utf8"), re.M | re.S):
        calls[f.name, m[1]] = set(re.findall(r"\b(\w+)\s*\(", re.sub(r"//.*", "", m[0])))
seen = {"doAuthed"}
while more := {n for (_, n), refs in calls.items() if refs & seen} - seen:
    seen |= more
hits = [(f, n) for f, n in calls if n in seen and n.startswith("Test")]
names = {n for f, n in hits}
names.add("TestCreateOrg_Unauthenticated")
print(*sorted(names), sep="\n")
print(len(names), collections.Counter(f for f, n in hits), file=sys.stderr)
'@ | python -B -X utf8 - | Set-Content -Encoding utf8 C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-doauthed-names.txt
```
- [x] **Step 1:** In `testserver_test.go`, add `sendAuthed(ctx context.Context, ts *httptest.Server, accessToken, method, path, body string) (*http.Response, error)`, independent of `testing.T`: builds and sends the request with the same context, client, cookie, JSON content type and CSRF header as now, and returns a wrapped error that says whether building or sending failed. `doAuthed` keeps `t.Helper()`, calls `sendAuthed` and `t.Fatalf`s on error with the same messages. Doc comments for both; the header rule stays in `sendAuthed` only.
- [x] **Step 2:** In `TestAcceptInvitation_ConcurrentAccept`, each goroutine waits on the existing barrier, calls `sendAuthed(ctx, ts, bobToken, http.MethodPost, "/api/v1/auth/invitations/"+invToken+"/accept", "")`, and on error stores it in `errs[idx]` and returns; on success it closes the body and stores the status in `results[idx]`. After `wg.Wait()`, the test goroutine `t.Fatalf`s on any `errs[i]` (naming `i`), then checks each status is 200 as now. No assertion changes.
- [x] **Step 3: break** (label `api-drift-break-sendauthed`): make `sendAuthed` return an error only when `path` ends in `/accept` (invitation creation in the same test also goes through it, `auth_test.go:2257`, and must still succeed); `TestAcceptInvitation_ConcurrentAccept` must fail on the test goroutine with the indexed request error after the workers join (no panic, no "FailNow called from a non-test goroutine"). Restore only the injected error with the Edit tool, keeping the uncommitted `sendAuthed` refactor.
- [x] **Step 4: after-run** with the same names (label `api-drift-sendauthed-after`): PASS, `diff-cases` against Step 0: SAME. `--count 3 --race` on `TestAcceptInvitation_ConcurrentAccept` (label `api-drift-concurrent-race3`).
- [x] **Step 5:** Commit with a log entry.

## Phase 3 — Lint, PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T09:12Z (branch `claude/test-audit-api-drift-guard`); lint clean, PR #383 open, Astra PR review (turn 11) applied at `a514e38d`, CI pending

- [x] **Step 1:** `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [ ] **Step 2:** Plan banners commit with its own log entry; push; PR to `dev` titled `test(api): guard the caller helpers against drift from registration`. Body per `CAMPAIGN.md` section 10: the new test as a case-set addition (Phase 2's SAME does not show it), its two users and two construction paths as rows, what it compares and asserts, the serial trade-off, the four Phase 1 breaks and the Phase 2 break with failure lines, every run's label, log path and runner `STATUS`/`CASES` lines, Astra review. Wait for CI with `gh pr checks <n> --watch` in the background; ready line to the orchestrator with the CI result.
