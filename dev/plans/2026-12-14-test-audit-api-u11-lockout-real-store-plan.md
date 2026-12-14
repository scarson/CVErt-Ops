# Test audit: API-U11, three lockout tests on the real store — plan

**Goal:** `TestDBLockout_CaseInsensitive`, `TestDBLockout_DifferentEmails` and `TestDBLockout_AdminUnlockWorks` test what their names say against the real store on a test database. Today they run the real lockout manager against `mockLockoutStore`, which keeps one counter for every email, so they pass with the behaviour they name broken. They keep their names; nothing is deleted.

**Architecture:** Test-only, in `internal/api/lockout_test.go`. The three tests build `newLockoutManager(db.Store, …)` over `testutil.NewTestDB` with users created through the store, and assert through the manager and the store's lockout state. The other tests in the file keep the fake: five exercise the manager's decisions on a state the fake sets up, and `TestDBLockout_FailOpenOnDBError` needs injected errors (`failingLockoutStore`).

**Tech Stack:** Go 1.27 `testing`, `testutil.NewTestDB`, the campaign runner `test-targeted`.

**Source:** "Tests that assert their own fake (3), for Sam" in `dev/test-suite-audits/2026-12-14/inventory-internal-api.md` section 4. Sam left the choice to the orchestrator ("Your call on the three TestDBLockout_* tests - discuss with Astra if appropriate", about 07:20 UTC), and the orchestrator chose option (a), "Three tests that assert only their own fake", in `DECISIONS.md`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, `gpt-6.3-astra`, cross-model, turn 18): "ready to execute after correcting the global-count break and moving the persisted unlock assertion before `Check`; no further plan-review round needed"; applied
**Overall:** 2/2 phases shipped. PR #416 (https://github.com/scarson/CVErt-Ops/pull/416) merged at `def343d5` on 2026-12-14 after CI passed every job on head `a785dd5c`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Three tests on the real store | ✅ Committed | `325d98fc` | 3 breaks red; SAME |
| 2 — Runs, lint, PR | ✅ Shipped | `a785dd5c` | PR #416 merged at `def343d5` |

### Deviations
- Round 1 (turn 18): the global-count break keeps the email parameter (`WHERE true` dropped `$2`, which pgx refuses, so the test would only have caught failed setup); `_AdminUnlockWorks` and `_DifferentEmails` read the stored state before `Check`, because `Check` clears an expired lock itself; state reads fail on error or nil.
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11).

### Discoveries
- Pre-existing, unchanged here (Astra turn 19): `TestDBLockout_FailOpenOnDBError` (`lockout_test.go`, the fail-open test) writes an `ERROR` record "lockout: get state" that no test captures (`api-u11-before.jsonl:78`, `api-u11-after.jsonl:71`), against the rule that test output is pristine. Reported to the orchestrator for placing.
- **Product defect, reported to the orchestrator (who confirmed the code reading and records it for Sam), not fixed here: the database account lockout does not engage for a user whose stored email has capitals.** Observed with a throwaway probe and read from the code; not established by the committed tests.
  - Registration stores the email as typed (`registerInput`, `auth.go:102`, `format:"email"`, no lowercasing).
  - Login finds the user by exact match (`GetUserByEmail`, `internal/store/queries/auth.sql:12-13`) and passes the typed email to the lockout manager (`auth.go:296,312,341,367`).
  - The manager lowercases it (`lockout.go:46,96`), and `users.email` is case-sensitive `text`, so `RecordLoginFailure` matches no row (`sql.ErrNoRows`, ignored) and `Check` treats the account as unknown.
  - A throwaway probe, not committed (logs `api-u11-probe-mixedcase`, `api-u11-probe-mixedcase-2`): after six wrong passwords, `lower.case@example.com` had a stored count of 5 and `locked_at` set (429), while `Mixed.Case@Example.com` had a stored count of 0 and no lock. Its later 429 came from the in-memory login rate limiter once enough attempts had been sent; with fewer attempts (the first probe) the right password then answered 200.
  - In the probe, only the in-memory rate limiter answered for such an account; no lock was stored.
  - `users.email` is unique case-sensitively (plain unique index on `text`, `migrations/000005_create_users.up.sql:18`; registration's existence check is the exact `GetUserByEmail`, `auth.go:143-149`), so two addresses that differ only by case can both register. Read from the code, not run.
  - The rewritten `TestDBLockout_CaseInsensitive` stores a lowercase address, as the manager assumes, so it does not cover this path.

## Context the executor needs

- **The manager** (`internal/api/lockout.go:19-120`): `newLockoutManager(s lockoutStore, threshold int, duration time.Duration)`. `Check`, `RecordFailure` and `RecordSuccess` lowercase the email, then call the store. `*store.Store` satisfies `lockoutStore` (`RecordLoginFailure`, `RecordLoginSuccess`, `GetLoginLockoutState`; `internal/store/auth.go:320-365`). An unknown email (`sql.ErrNoRows`) is allowed. Other store errors fail open.
- **The queries** (`internal/store/queries/auth.sql:89-106`):
  - `RecordLoginFailure` increments `failed_login_count` and sets `locked_at` once the count reaches the threshold, `WHERE email = @email`.
  - `RecordLoginSuccess` resets both.
  - `GetLoginLockoutState` reads both.
- `users.email` is case-sensitive `text` (`migrations/000005_create_users.up.sql:7`), so the manager's lowercasing is what makes mixed-case input match a lowercase stored address.
- **Admin unlock:** `Store.AdminUnlockUser(ctx, userID)` (`internal/store/admin_user.go:137-148`, query `AdminUnlockUser` in `internal/store/queries/admin_users.sql`; read it before Step 3) is what the admin unlock endpoint calls.
- **The fake** (`lockout_test.go:15-58`) keeps one counter. `TestDBLockout_AllowsFirstAttempt`, `_LocksAfterThreshold`, `_AutoUnlocksAfterDuration`, `_SuccessResetsCounter` and `_NonexistentUserAllowed` keep it, and `TestDBLockout_FailOpenOnDBError` keeps `failingLockoutStore`.
- **Holds:** check `CAMPAIGN.md` section 3 and `gh pr list --base dev --state open --json number,title,files` for `lockout_test.go` first.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs". `codex-collab` takes Codex slots itself. Log entry names come from `date -u`. CI must pass every job before the ready line (`CAMPAIGN.md` section 10).

## Phase 1 — Three tests on the real store

**Execution Status:** ✅ SHIPPED at `325d98fc` on 2026-12-14 (PR #416 merged at `def343d5`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

- [x] **Step 0: before-run** (label `api-u11-before`) of every `TestDBLockout_*` test (9) plus the database-only control `TestRoleRecompute_SingleGroup`: PASS.
- [x] **Step 1: `TestDBLockout_CaseInsensitive`.**
  - Setup: `t.Parallel()`, `db := testutil.NewTestDB(t)`, a user `victim@example.com` (lowercase) created with `db.MustCreateUser(t, ctx, "victim@example.com", "Test User", "hash", 1)` (no password is checked), and `m := newLockoutManager(db.Store, 3, 15*time.Minute)`.
  - `m.RecordFailure(ctx, …)` with `Victim@Example.com`, `victim@example.com` and `VICTIM@EXAMPLE.COM`.
  - `db.GetLoginLockoutState(ctx, "victim@example.com")`: fail at once on an error or nil state, then require `FailedCount` 3 and a non-nil `LockedAt`.
  - `m.Check(ctx, "victim@example.com")` must be locked, with a positive `retryAfter` (no exact duration: the database and Go clocks differ). `m.Check(ctx, "VICTIM@example.COM")` must also be locked.
  - Use `t.Errorf` for these, not `t.Fatal`, so a break shows both the state and the decisions.
- [x] **Step 2: `TestDBLockout_DifferentEmails`.**
  - Setup: `t.Parallel()`, two users, `locked@example.com` and `other@example.com` (as in Step 1), threshold 5, duration 15 minutes.
  - Five `RecordFailure` calls for `locked@example.com` (the existing loop count).
  - First the stored states, each read failing at once on an error or nil: `locked@example.com` has 5 and a non-nil `LockedAt`; `other@example.com` has 0 and nil `LockedAt`.
  - Then `Check` locks `locked@example.com` (positive `retryAfter`) and allows `other@example.com` with `retryAfter` 0.
- [x] **Step 3: `TestDBLockout_AdminUnlockWorks`.**
  - In this order (`t.Parallel()`, threshold 5, duration 15 minutes, user created as in Step 1):
    1. Five `RecordFailure` calls (the existing loop count); `Check` must be locked (fatal).
    2. The stored state has 5 and a non-nil `LockedAt` (fatal on a read error or nil).
    3. `db.AdminUnlockUser(ctx, user.ID)` succeeds.
    4. Read the stored state at once: 0 and nil `LockedAt`. This comes before `Check`, because `Check` clears an expired lock itself (`lockout.go:59-69`), so an unlock that only backdated `locked_at` would otherwise pass.
    5. `Check` is allowed with `retryAfter` 0.
  - It no longer resets fields by hand.
- [x] **Step 4:** Update the file's ABOUTME line 2 to say which tests use the fake and which the real store. Add a doc comment to each of the three tests (they have none) saying what it checks against the real store, and replace their inline comments about the fake. The other tests' comments stay.
- [x] **Step 5: breaks.** Each is a temporary edit of production code, undone with the Edit tool and checked with `git diff` (the file is clean afterwards):
  - `api-u11-break-normalise`: remove `email = strings.ToLower(email)` from `RecordFailure` (`lockout.go`). `_CaseInsensitive` FAILS: the mixed-case failures match no row.
  - `api-u11-break-global-count`: in the generated query string of `RecordLoginFailure` (`internal/store/generated/auth.sql.go:397-423`, the `recordLoginFailure` constant; `$1` is the threshold and `$2` the email), change `WHERE email = $2` to `WHERE (email = $2 OR $2::text <> '')`, which keeps both parameters, so every user's count rises. The intended account still reaches 5 and locks; `_DifferentEmails` FAILS because the other account has failures and a lock. Do not edit the `.sql` file (sqlc is not regenerated). Do not commit the edit.
  - `api-u11-break-unlock-noop`: make `Store.AdminUnlockUser` return the user without unlocking, for example by reading it with `q.GetUserByID` instead of `q.AdminUnlockUser`. `_AdminUnlockWorks` FAILS.
- [x] **Step 6:** After-run (label `api-u11-after`, same 10 names): PASS, `diff-cases` against `api-u11-before`: SAME. Commit with a log entry. Subject: "strengthen".

## Phase 2 — Runs, lint, PR

**Execution Status:** ✅ SHIPPED at `a785dd5c` on 2026-12-14 (PR #416 merged at `def343d5`)

- [x] **Step 1:** `--count 3 --race` on the 10 names (label `api-u11-race3`): three passes each, no `DATA RACE`.
- [x] **Step 2:** `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [ ] **Step 3:** Commit the plan banners with their own log entry, push, and open a PR to `dev` titled `test(api): three lockout tests on the real store`. The body covers:
  - why the three tests could not fail before;
  - what each one now asserts;
  - the three breaks, with their failure lines;
  - the loop counts (five failures in `_DifferentEmails` and `_AdminUnlockWorks`, three in `_CaseInsensitive`), unchanged;
  - the lint result;
  - the case set and the race run;
  - runner status lines and log paths;
  - that the other six tests keep the fake, and why;
  - the Astra review.

  Then wait for CI with `gh pr checks <n> --watch` in the background, and send the orchestrator the ready line with the head SHA and the CI result.

Do NOT: delete or rename a test; change production code except the temporary break edits; change `internal/testutil`.
