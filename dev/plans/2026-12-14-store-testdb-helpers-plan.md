# Store-Level `TestDB` Helpers Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Give `testutil.TestDB` six setup and inspection helpers that packages now copy into their own test files, so the copies can go and every package uses the production path the helper takes.

**Architecture:** Six methods on `*testutil.TestDB` in `internal/testutil/must.go`, beside the existing `MustCreateOrg`/`MustCreateUser`, with the same conventions: `(t *testing.T, ctx context.Context, ...)` first, `t.Helper()`, and `t.Fatalf("setup: ...")` on error. Each is the body of an existing package-local copy, moved, not rewritten. Callers outside `internal/testutil` are not changed: the owning sessions adopt the helpers in their own PRs.

**Tech Stack:** Go 1.27, the existing `internal/store`, `internal/store/generated` and `internal/merge` packages (already imported by `testutil`), the campaign runner `test-targeted`.

**Campaign context:** test-suite audit of 2026-12-14, area `infra`, D8 unit 7 (moved ahead of unit 6 by the orchestrator, so the store-data session can adopt the helpers now). Findings INFRA-5, INFRA-7 and INFRA-8: `dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` section 3 (the duplicate table) and section 7. The store-data session is the main consumer; its requested signatures, if they arrive, replace the proposals below (Task 1.1 step 1).

---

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turn 22: "executable as written"; its count-wording nit applied)
**Overall:** Shipped: PR #413 merged at `7437522b` on 2026-12-14T10:45Z with every CI job passing. Branch `claude/test-audit-store-helpers` cut from `origin/dev`. Review round 1 (Astra turn 20): 2 blocking (two missing break tests; a delivery fixture that debounced) and 7 smaller findings, all applied in this revision; the membership helper now takes an existing user.

The phase ships in one PR; its banner becomes ✅ SHIPPED, with the merge SHA, when the PR merges.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Six helpers on TestDB | ✅ Shipped | `87bfc0b0`, `1baaaa3c` (merge `7437522b`) | 6 tests green; 6 break tests red; after-run 80 cases, only additions |

### Deviations
- Task 1.1 step 1: the store-data session answered the signature question (sent 09:43Z) at about 10:34Z, after the PR opened; its two changes (`testing.TB`; each comment names its pool) are applied in a follow-up commit.

### Discoveries
- The copies match as the plan expected (plan review turn 20): the rule and pending-count copies are byte-identical, the sentinel copies differ only in naming and messages. No copy was wrong.

---

## Rules

```
BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (sections 7 and 16)
Follow TDD: write failing test → implement → verify green.
```

```
BEFORE marking this task complete:
1. Review the tests against dev/testing-pitfalls.md
2. Run the tests and confirm green
If an assertion races or flakes, fix it with deterministic synchronization,
never by weakening it; if that fails, STOP and raise it to the orchestrator.
```

Campaign rules (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, binding): tests only through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg ./internal/testutil --run <Name>... --label infra-u7-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra` (never `--db no`, never `--whole-package`); change only `internal/testutil` and this unit's docs; one implementation-log entry per commit; one plain git command per Bash call; `golangci-lint run --allow-parallel-runners ./internal/testutil/...` before the PR; every CI job passing on the final head (D9).

Do NOT: change or delete the package-local copies (`internal/store`, `internal/notify`, `internal/merge`, `cmd/cvert-ops`, `internal/api` own them); write raw SQL where the copy used a store method; add a helper nobody calls today.

---

## Phase 1 — Six helpers on TestDB

**Execution Status:** ✅ SHIPPED at `87bfc0b0` (signatures in `1baaaa3c`) on 2026-12-14 (PR #413 merged at `7437522b`)

### Task 1.1: Signatures, tests, helpers

**Files:**
- Modify: `internal/testutil/must.go`
- Create: `internal/testutil/must_test.go` (`package testutil_test`, so the tests call the helpers as adopters will)

**Step 1 — signatures.** Record in Deviations whether the store-data session answered the signature question (sent 2026-12-14 09:43Z) and what it changed. Without an answer, build these, each a move of the named copy:

| Helper | Moved from | Body |
|---|---|---|
| `MustIngest(t, ctx, patch feed.CanonicalPatch, source string)` | `internal/merge/range_data_integration_test.go:15` (`mustIngest`); also the patterns at `internal/store/check_test.go:32-37` (arguments in the other order) and `internal/store/fix_status_test.go:20-25` | `merge.Ingest(ctx, tdb.Store, patch, source)`; fail with the CVE ID, the source and `patch.SourceID` (fix_status's extra diagnostic, which tells one of a CVE's several advisories from another) |
| `MustCreateOrgMember(t, ctx, orgID, userID uuid.UUID, role string)` | existing `CreateOrgMember` setup calls, including discarded and manually checked errors (INFRA-8; 127 in `internal/api` and 121 in `internal/store` tests at `eedb40e8`, 6 and 35 of them `_ =`); `internal/store/scim_roles_test.go:50` (`mustCreateOrgMemberUser`) becomes `MustCreateUser` plus this | `CreateOrgMember(ctx, orgID, userID, role)`; fail with the org, the user and the role. Membership only: it takes an existing user, so the same-user fixtures (`internal/store/org_test.go:122-124`, `internal/store/org_member_removal_test.go:117-130`) and the api login helper, which needs a password user (`internal/api/apikeys_test.go:670-679`), can use it |
| `MustCreateAlertRule(t, ctx, orgID uuid.UUID, name string) *store.AlertRuleRow` | `internal/store/alert_rule_test.go:21` and `internal/notify/testhelpers_test.go:17` (byte-identical) | `CreateAlertRule` with logic `and`, one `severity eq critical` condition, status `draft` |
| `SetOrgSuspended(t, ctx, orgID uuid.UUID, suspended bool)` | `internal/store/alert_event_suspension_test.go:19`; raw-SQL copies at `internal/notify/org_suspension_test.go:23` and `internal/alert/org_suspension_test.go:27-36` | `AdminPatchOrg(ctx, orgID, store.AdminPatchOrgParams{Suspend: &suspended})` (the production path, which keeps an existing suspension timestamp and skips deleted orgs, `internal/store/admin_org.go:106-120`; INFRA-7) |
| `CountPendingDeliveries(t, ctx, ruleID, channelID uuid.UUID) int` | `internal/store/notification_delivery_test.go:39` and `internal/notify/dispatcher_test.go:16` (byte-identical) | `SELECT COUNT(*) FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'` through `tdb.DB()` |
| `ReadEncryptionSentinel(t, ctx) []byte` | `internal/store/encryption_sentinel_test.go:28` and `cmd/cvert-ops/rotate_test.go:119` | `SELECT value FROM system_settings WHERE key = $1` with `store.EncryptionSentinelSetting`, through `tdb.Pool()` |

Before moving each body, read every copy and record a difference between copies in Discoveries; the move keeps the store-package copy's behaviour unless a difference shows that copy is wrong. Failure messages take the `setup:` prefix of `must.go`'s existing helpers.

**Step 1b — baseline**, before any test is written: every `internal/testutil` test except `TestRyuk_ReapsOrphanedContainers` (list with `go test -list '.*' ./internal/testutil`), label `infra-u7-before`.

**Step 2 — tests (red: BUILD_FAIL, then green).** One test per helper, each `t.Parallel()` on its own `NewTestDB`. Every read-back that can return nil (`MustGetCVE`, `GetOrgMemberRole`, `GetAlertRule`, `GetOrgByID`) is checked non-nil before its fields are compared.
- `TestMustIngest_StoresTheCVE`: `MustIngest` of `GoldenPatch(t, "nvd", "CVE-2017-17461")` with source `nvd`; `MustGetCVE` returns the CVE (non-nil), and `GetCVESources(ctx, cveID)` returns exactly one row whose source name is `nvd` and whose source ID is the patch's `SourceID`.
- `TestMustCreateOrgMember_AddsMembershipWithRole`: an org and a `MustCreateUser` user; after `MustCreateOrgMember(..., "admin")`, `GetOrgMemberRole(ctx, orgID, userID)` is non-nil and `admin`.
- `TestMustCreateAlertRule_CreatesDraftRule`: the returned rule reads back through `GetAlertRule(ctx, orgID, id)` (non-nil) with the name, status `draft`, logic `and`, and conditions that decode to exactly one `{"field":"severity","operator":"eq","value":"critical"}`.
- `TestSetOrgSuspended_SuspendsAndUnsuspends`: suspend, then `GetOrgByID(ctx, orgID)` (non-nil) has `SuspendedAt.Valid`; unsuspend, then not (`internal/store/org.go:141-159`).
- `TestCountPendingDeliveries_CountsOnlyPendingForRuleAndChannel`: rows built through the store's delivery methods, in this order, because two pending alert deliveries for one (rule, channel) debounce into one row (`internal/store/notification_delivery.go:29-56`):
  1. an alert delivery for (rule R, channel C), then claimed with `ClaimUntilDeliveriesAttempted` (as `notification_delivery_test.go:97-108`, avoiding the clock race in `dev/testing-pitfalls.md`), so it is processing, not pending;
  2. a pending alert and a pending resolution for (R, C), which batch separately (`notification_delivery.go:59-63`);
  3. a pending delivery for (R, another channel), and one for (another rule, C).
  The count for (R, C) is 2.
- `TestReadEncryptionSentinel_ReadsTheStoredValue`: `AppStore.EnsureEncryptionSentinel(ctx, key, [32]byte{})` writes it; the expected bytes are read independently with `generated.New(tdb.DB()).GetSystemSetting(ctx, store.EncryptionSentinelSetting)`; the helper's result is `bytes.Equal` to them (the ciphertext's nonce is random, so it cannot be recomputed).
No test covers a helper's failure path: each calls `t.Fatalf`, which needs a real failing `*testing.T`. Do not fake a `testing.T` to cover it.

**Step 3 — implement** the six methods in `must.go` (imports: `internal/feed`, `internal/merge`, `internal/store` as needed). Run the six tests plus `TestGoldenPatch_NVDInParallelTest` (green).

**Step 4 — commit** `test(testutil): store-level TestDB helpers`, with its log entry.

**Step 5 — break tests** (after the commit; each from a clean tree, restored with `git checkout -- internal/testutil/must.go`, tree clean after):
1. `MustCreateAlertRule` creates status `active`: its test fails.
2. `SetOrgSuspended` ignores `suspended` and always suspends: its test fails at the unsuspend check.
3. `CountPendingDeliveries` drops the `channel_id` condition and its bound argument: its test fails (3, want 2), not with a parameter-count error.
4. `MustCreateOrgMember` skips the membership: its test fails on the nil role.
5. `MustIngest` passes source `mitre` instead of the given one: its test fails on the source name.
6. `ReadEncryptionSentinel` returns the bytes with one changed: its test fails on `bytes.Equal`.

**Step 6 — after-run, lint, PR.** After-run the Step 1b list plus the six, `diff-cases` (only additions); lint 0 issues; plan status commit; PR titled `test(testutil): store-level TestDB helpers` listing, per helper, the copies it replaces and the session that owns them; Astra rounds; CI green on the final head; the orchestrator's ready line.
