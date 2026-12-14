# Store tests on the TestDB helpers (memberships and alert rules): implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`, the store part of unit U-store-3 (SD-3 and the `mustCreateAlertRule` part of SD-6 of `dev/test-suite-audits/2026-12-14/inventory-internal-store.md`), unblocked by PR #413, which added the helpers to `testutil.TestDB` (`internal/testutil/must.go`). The merge part (`MustIngest`) is a separate PR.

**Goal:** Setup calls of `CreateOrgMember` in the store test files no other work holds use `TestDB.MustCreateOrgMember`, so a failed membership insert fails the test at the step that broke; the unheld callers of the local `mustCreateAlertRule` use `TestDB.MustCreateAlertRule`. No production code changes.

**Architecture:** `MustCreateOrgMember(t, ctx, orgID, userID, role)` calls `CreateOrgMember` on the superuser store and fatals on error; it has the same `ON CONFLICT DO NOTHING` behaviour (`must.go:66-75`). `MustCreateAlertRule` creates the same draft rule as the local helper (`must.go:76-90`, `alert_rule_test.go:21-33`).

**Tech Stack:** Go 1.27, `internal/testutil`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 17, STATUS OK), plan and diff together; no conversion findings; two other findings applied (see Deviations). `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 1/2 phases shipped; phase 2 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Conversion | ✅ Shipped | `a1102582` | 2026-12-14 |
| 2 — Verification and PR | 🚧 In progress | — | PR #429 (https://github.com/scarson/CVErt-Ops/pull/429), branch `claude/store-testdb-helpers` |

### Deviations
- The conversion is mechanical and the orchestrator specified its scope, so the plan was written after it, and the Astra review covers the plan and the diff in one round.
- This plan was first written to `dev/plans/2026-12-14-store-testdb-helpers-plan.md`, the name of PR #413's own plan, and overwrote it in commit `547158ac`. The review caught it; #413's plan is restored unchanged from `origin/dev` and this plan has its own name.
- `notification_channel_test.go:758` said `mustCreateAlertRule` creates an `activating` rule; both helpers create a `draft` rule. The comment now says the test sets the status explicitly so it does not depend on the helper's. Comment only; no rerun.
- The handoff counted 36 discarded calls; the conversion found 35 (`org_test.go` 14, `org_tx_test.go` 14, `org_tier_test.go` 5, `apikey_test.go` 2).

### Discoveries
- With the membership insert failing, `TestCountAlertRulesByOrg` and `TestGetOrgAPIKey` passed on `origin/dev`, and `TestGetOrgOwnerCount` failed only at its final assertion ("GetOrgOwnerCount = 0, want 2"). See Phase 2.

## Phase 1 — Conversion

**Execution Status:** ✅ SHIPPED at `a1102582` on 2026-12-14

A one-off script converted three shapes in `admin_list_test.go`, `apikey_test.go`, `group_test.go`, `mfa_test.go`, `org_member_removal_test.go`, `org_test.go`, `org_tier_test.go`, `org_tx_test.go`, `scim_roles_test.go`, `store_test.go`:
- `_ = X.CreateOrgMember(ctx, ...)` (35);
- `if err := X.CreateOrgMember(ctx, ...); err != nil { t.Fatalf(...) }` (61);
- `err = X.CreateOrgMember(ctx, ...)` followed by `if err != nil { t.Fatalf(...) }` (4, in `store_test.go`),
to `X.MustCreateOrgMember(t, ctx, ...)`. Kept: the two calls of `TestCreateOrgMember_Duplicate` (`org_test.go`), which test the `ON CONFLICT` behaviour. No `CreateOrgMember` call is left in the ten files otherwise, and none of the converted calls is inside a goroutine. The rejoin calls (a user re-added after removal) are converted: the helper calls the same method, so their behaviour is unchanged.

`mustCreateAlertRule(t, X, ctx, ...)` became `X.MustCreateAlertRule(t, ctx, ...)` in `admin_list_test.go` (3), `alert_rule_channel_test.go` (12), `notification_channel_test.go` (1), `scheduled_report_test.go` (1). The local helper stays in `alert_rule_test.go`, held by the fan-out work; `setOrgSuspended` and `countPendingDeliveries` are defined and used only in held files and are left.

## Phase 2 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 11:14Z (branch `claude/store-testdb-helpers`)

1. The 224 tests of the 13 changed files, by name, before (detached worktree at `origin/dev`) and after; `diff-cases` SAME (254 cases).
2. Break test on both versions: the `CreateOrgMember` insert names a column that does not exist (`internal/store/generated/org.sql.go:162`), and three tests whose call was discarded run. Before: 2 pass, `TestGetOrgOwnerCount` fails at `org_test.go:407: GetOrgOwnerCount = 0, want 2`. After: all 3 fail at setup, for example `apikey_test.go:249: setup: CreateOrgMember(...): create org member: ERROR: ...`. Restored with `git checkout --`.
3. `--race --count 3`, lint, log entry, Astra review, PR, CI with `gh pr checks <n> --watch`, ready line. Shards: the changed tests are in both `Test: Store (A-I)` and `Test: Store (J-Z)`; none is added or renamed.
