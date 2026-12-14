# Vitest runtime and shared test support Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. The test-suite audit campaign forbids further Claude agents, so the `web` session executes it inline.

**Goal:** Four PRs to `dev`: delete two components nothing imports, make the Vitest suite in `web/` cheaper to run, give its specs one set of typed fixtures and helpers with 18 tests that fail when the behaviour in their title is broken, and cover the two route-parameter watches.

**Architecture:** Phase 0 deletes `FeedStatusView.vue`, `ErrorAlert.vue` and their specs. Phase 1 changes only how specs run: six DOM-free specs move to the node environment, and `reka-ui` pre-bundling is adopted only if measurement shows a gain. Phase 2 adds three helper modules in `web/src/__tests__/`, adopts them, repairs teardown, and strengthens assertions. Phase 3 adds two real-router specs. Phases 1 to 3 change no production file. They run in that order, each branching from `origin/dev` after the one before it has merged.

**Tech Stack:** Vitest 4.1.12, jsdom, @vue/test-utils 2, Vue 3, TypeScript (`vue-tsc`), the campaign runner `test-targeted`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 independent rounds (Astra); round 2's single finding (Phase 3 case count) applied as it stated, not re-reviewed
**Overall:** 4/4 phases shipped.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 0 — Delete the two unused components | ✅ Shipped | `3e5091fb` | PR #343 merged 2026-12-14 (`9b8a1973`) |
| 1 — Vitest runtime | ✅ Shipped | `27b19b76`, `271f20a5` | PR #354 merged 2026-12-14 (`ecd69159`) |
| 2 — Shared test support, hygiene, assertions | ✅ Shipped | `d805d4f4`, `ab785bb6`, `fd2737c2`, `0987f931`, `b8ceb9c9` | PR #358 merged 2026-12-14 (`81cd24cb`) |
| 3 — Route-parameter specs | ✅ Shipped | `71199837` | PR opening from `claude/test-audit-web-routes` |

### Deviations
- Phase 0: the one-sentence `PLAN.md` edit is left out while PR 329 holds the file; asked the orchestrator.
- Phase 1: the node annotations and the pre-bundling screen start before Phase 0 merges; they do not depend on it.
- Phase 2: branched from `origin/dev` while Phase 1 waits to run its full-suite timings. It shares no spec or config file with Phases 0 or 1. This plan is updated for it only on the Phase 1 branch until Phase 1 merges.

### Discoveries
- Phase 1, Task 1.1: the screen passed with 12 other Codex turns on the host. `WALL` off 8.03 / 8.60 s, on cold 8.15 s, on warm 5.74 / 6.10 s; summed import 36.6 / 33.1 s off and 16.4–18.1 s on; unrelated node spec cold 1.32 s on, 1.13 s off. Logs: `runs/web/*web-screen-*`, `*web-unrelated-*`.
- Phase 1: a cold cache pre-bundles `reka-ui` even for a run that selects only a node spec (the `deps` directory appears after it).
- Phase 1, Task 1.3: four full runs, 677 of 677 each, on a host running other sessions' work. `WALL` off 21.87 / 25.65 s, on 17.29 s (cold) / 20.19 s (warm); summed import 201 / 228 s off, 63 / 99 s on. Both "on" runs beat both "off" runs, so the optimizer stays.
- Phase 2: `git checkout -- <directory>` after a break run also discards uncommitted specs under it. Commit the specs before breaking production code.

---

## Background and binding rules

Source findings: `dev/test-suite-audits/2026-12-14/inventory-web-vitest.md` (per-file inventory; findings are named `WEB-<n>` there). Campaign rules: `CAMPAIGN.md` beside it (section 7: a fix must not weaken the suite; section 10: PR criteria). Decisions: `DECISIONS.md`, "Vitest fixes: two test PRs, and the 20 tests that miss their named behaviour are strengthened".

- **Runner.** Every Vitest run goes through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted vitest --cwd <worktree>/web --file <spec>... --label web-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/web`. Never `npx vitest run`. The last four output lines are `STATUS`, `CASES`, `WALL`, `LOG`.
- **Scope.** Only files under `web/`, plus `dev/plans/` and `dev/implementation-log/`. The one exception is a single sentence of `PLAN.md` in Phase 0.
- **Added coverage is Phase 3's two specs and nothing else.**
- **Every surviving test keeps its full title.** The suite is 696 tests at the audited commit, 677 after Phase 0 removes 19, and 679 after Phase 3 adds 2.
- **Approvals.** On 2026-12-14 Sam ruled, relayed by the campaign orchestrator: "Delete both unused components; add the route-parameter tests. No preference from me on the product defect items."
- **Production breaks are temporary.** After every break run: `git checkout -- web/src/<file>` then `git status --short` showing no production file.
- **If a strengthened assertion fails on unbroken code, stop.** That is a product bug: record it in Discoveries and tell the orchestrator. Do not soften the assertion.
- **If any assertion flakes, fix the synchronisation** (`flushPromises`, awaiting the trigger); never remove or loosen the assertion.
- **Pitfalls to re-read before each PR:** `dev/testing-pitfalls.md` section 12 (frontend state and error handling) and section 16 (test infrastructure hygiene).
- **Codex slots.** The campaign allows two Codex turns at once, reserved atomically. Before each turn: `mkdir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex-slots/slot-1`; if it fails, `slot-2`; if both fail, do other work and try later. Write `cvert-testaudit-web` into `<slot>/holder`, and `rm -r` the slot as soon as the turn's `STATUS` line arrives, whatever the status. A slot whose holder is not running per `codex-collab list` and whose holder file is over two minutes old is stale: remove it and tell the orchestrator.
- **Commit message trailer:** `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`. One implementation-log file per work commit (`dev/implementation-log/README.md` has the naming rule).
- **Case counts, step by step:** 696 at the audited commit; 677 after Phase 0; 679 after Phase 3. Regression tests of the later dialog fix are counted separately, after 679.

## Checklist for every PR

1. Before starting: `gh pr list --base dev --state open --json number,title,files`; no file of this phase is in another open PR.
2. PR body: runner status lines and log paths; the case set before and after by file and full title, with status; every break run with its failing line.
3. A changed test that contains a data loop: state its rows before and after.
4. `npm run lint` (runs with `--fix`; inspect `git diff`) and `npm run type-check` clean.
5. One implementation-log entry per commit.
6. Astra review, at most three rounds, rounds and dispositions in the PR body.
7. `git diff --stat origin/dev` shows only this phase's files.
8. Report to the orchestrator, who merges.

---

## Phase 0 — Delete the two unused components

**Execution Status:** ✅ SHIPPED at `3e5091fb` on 2026-12-14 (PR #343 merged at `9b8a1973`). The `PLAN.md` sentence needed no edit: PR 329 removed it when it merged.

Branch `claude/test-audit-web-unused` from `origin/dev`.

No source file imports `web/src/views/FeedStatusView.vue` (`/admin/feeds` loads `views/admin/AdminFeedsView.vue`, `web/src/router/index.ts`) or `web/src/components/ErrorAlert.vue`.

**Step 1.** Record the 19 titles: run `src/views/__tests__/FeedStatusView.test.ts` and `src/components/__tests__/ErrorAlert.test.ts` (`web-unused-specs`), then `test-targeted cases --log <that report>`.

**Step 2.** Run the whole suite before the change (`web-unused-before`, `--whole-suite`). Expected: 696 passed.

**Step 3.** `git rm` the two components and the two specs. Then two one-line edits that would otherwise name a file that does not exist:

- `web/src/views/admin/AdminFeedsView.vue`, the second `ABOUTME` line: replace "Extends the FeedStatusView pattern with admin-specific actions." with a description of what the view does, read from the file.
- `PLAN.md`: delete the sentence "`web/src/views/FeedStatusView.vue` exists but has no route." and nothing else on that line. Another session has claimed `PLAN.md`; `CAMPAIGN.md` section 3 allows editing only lines that cite a renamed test, while the orchestrator's instruction for this PR names `PLAN.md` among the living documents to update. Say in the PR body that this line is in a claimed file, so the orchestrator can sequence the merge.

**Step 4.** Before deleting (Step 3), search the whole repository for `FeedStatusView|ErrorAlert` and for the 19 titles, so every citation is known. After deleting: `web/src` has no match, and neither do `dev/testing-pitfalls.md`, `dev/implementation-pitfalls.md`, `CLAUDE.md` or `PLAN.md`. Dated reports and plans under `dev/` and `docs/perf-audits/` mention the components as of their date and are not rewritten; say so in the PR body.

**Step 5.** Whole suite after (`web-unused-after`). Expected: 677 passed. `test-targeted diff-cases --before <before.json> --after <after.json>` → `REMOVED: 19`, `ADDED: 0`, `STATUS_CHANGED: 0`, `STATUS: DIFFERENT` (exit 1, expected here). Put the 19 removed lines in the PR body as the removal map and check they equal Step 1's.

**Step 6.** `npm run lint`, `npm run type-check`, `npm run build` clean. Implementation-log entry, Astra review, PR.

---

## Phase 1 — Vitest runtime

**Execution Status:** ✅ SHIPPED at `27b19b76`, `271f20a5` on 2026-12-14 (PR #354 merged at `ecd69159`).

Branch: `claude/test-audit-web-runtime` from `origin/dev` with Phase 0 on it (merge `origin/dev` into the branch that carries this plan).

**Order: Task 1.2 first, then 1.1,** so the screen and its unrelated-spec check already have the node annotations in place.

### Task 1.1: Screen `reka-ui` pre-bundling on the specs that render it

**Files:** `web/vitest.config.ts` (temporary until the decision).

The set (they mount dialogs or selects): `src/views/__tests__/{MembersView,GroupsView,WatchlistListView,WatchlistDetailView}.test.ts`, `src/components/watchlist/__tests__/{AddItemDialog,CreateWatchlistDialog}.test.ts`, `src/components/settings/__tests__/{GroupDialog,GroupMembersDialog,InviteMemberDialog}.test.ts`, `src/components/account/__tests__/MfaSettingsCard.test.ts`.

**Step 1.** Run the set twice with the config unchanged (`--label web-screen-off-1`, `-2`). Record `WALL` and, from each `.log`, the `Duration` line (its `import` and `environment` sums).

**Step 2.** Add to `test:` in `web/vitest.config.ts`:

```ts
      deps: {
        optimizer: {
          client: {
            // reka-ui's index re-exports every primitive; pre-bundling it loads one file per worker.
            enabled: true,
            include: ['reka-ui'],
          },
        },
      },
```

**Step 3.** Delete only the optimizer cache: the `deps` directories under `web/node_modules/.vite` (list them, then `Remove-Item -Recurse -Force -LiteralPath <each>` from PowerShell; leave the rest of `.vite`). Run the set once (`web-screen-on-cold`), then twice more (`web-screen-on-warm-1`, `-2`).

**Step 4.** Cold-start cost on an unrelated node spec: delete the optimizer cache again and run `src/lib/api/__tests__/problems.test.ts` once with the optimizer on, then once with it off. Leave `web/vitest.config.ts` in whichever state the decision below selects.

**The screen passes only if all of these hold** (thresholds fixed before measuring): every warm "on" run is at least 10% faster in `WALL` than every "off" run; the cold "on" run of the set is no slower than the slower "off" run; the unrelated spec's cold "on" run is at most 2 s slower than its "off" run; all tests of the set pass; the console output has no new warning. If it fails, remove the optimizer block and record the numbers in Discoveries.

### Task 1.2: Run six DOM-free specs in the node environment

**Files (modify):** `web/src/composables/__tests__/usePagination.test.ts`, `web/src/lib/__tests__/{dates,feedLogStatus,password,utils}.test.ts`, `web/src/lib/api/__tests__/problems.test.ts`.

**Step 1.** Run the six before the change (`web-node-before`).

**Step 2.** In each file, insert after the two `ABOUTME` lines, followed by the existing blank line:

```ts
// @vitest-environment node
```

**Step 3.** Run the six again (`web-node-after`). Expected: `STATUS: PASS`, 29 cases, and `environment` near 0 ms in the `Duration` line. `test-targeted diff-cases --before <before.json> --after <after.json>` → `STATUS: SAME`.

**Do NOT move `src/stores/__tests__/auth-client-responses.test.ts`,** although it passes under node: Node 24 provides `navigator.locks` and jsdom does not, so its 401 cases would take the locked refresh path in `web/src/lib/api/client.ts` (`refreshAcrossTabs`) instead of the one they exercise now.

### Task 1.3: Full-suite before-and-after, two pairs

**Step 1.** Send the orchestrator one line before the first full run (`SendMessage` to `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`), so it can hold other load.

**Step 2.** Commit the work of Tasks 1.1 and 1.2 first, so the tree can switch cleanly.

**Step 3.** Four runs with `--whole-suite`, within minutes of each other, the two changes measured apart. Note what else was running (`codex-collab list`, `test-targeted slots`, the orchestrator's answer).

- If the screen passed, all four have the node annotations: (1) optimizer off, (2) optimizer on with a cold optimizer cache, (3) optimizer off, (4) optimizer on, warm. Keep the optimizer only if both "on" runs are faster in `WALL` than both "off" runs.
- If the screen failed, two pairs of `git switch --detach origin/dev` (before) against this branch (after).

The node annotations' own saving is Task 1.2's six-spec before-and-after.

**Expected:** 677 passed in all four; `diff-cases` against Phase 0's `web-unused-after` report → `STATUS: SAME`; `.log` output free of warnings. If the result does not support a change, say so in the PR body; do not rerun.

### Task 1.4: Gate, review, PR

`cd web && npm run type-check`, then `npm run lint` (it runs with `--fix`: inspect `git diff` afterwards). Write the implementation-log entry, Astra review (at most three rounds, session `cvert-testaudit-web`), push, `gh pr create --base dev` with: runner status lines and log paths, the case diff, the four timings and host load, the optimizer decision with its numbers, and the six-not-seven note. Report to the orchestrator, who merges.

---

## Phase 2 — Shared test support, hygiene, assertions

**Execution Status:** ✅ SHIPPED at `b8ceb9c9` (last of five commits) on 2026-12-14 (PR #358 merged at `81cd24cb`).

Branch `claude/test-audit-web-support` from `origin/dev` **after Phase 1 is merged**. Phases 1 and 2 share no spec or config file.

**Spec files touched (39):**
`components/__tests__/{AppSidebar,OrgSuspendedBanner}`, `components/account/__tests__/{ChangePasswordCard,MfaSettingsCard}`, `components/auth/__tests__/{ForcedPasswordStep,MfaChallengeStep,MfaEnrollStep}`, `components/mfa/__tests__/{MfaEnrollment,RecoveryCodesDisplay}`, `components/cve/__tests__/{CveResultsTable,CveScoreCard,CveSearchFilters,CveSourceComparison}`, `components/settings/__tests__/{GroupDialog,GroupMembersDialog,InviteMemberDialog}`, `components/watchlist/__tests__/{AddItemDialog,CreateWatchlistDialog}`, `lib/api/__tests__/client`, `router/__tests__/guards`, `stores/__tests__/{auth,auth-sign-in}`, `views/__tests__/{AccountView,CreateOrgView,CveDetailView,CveSearchView,CveSearchView.routing,ForgotPasswordView,GroupsView,InvitationView,LoginView,MembersView,NotFoundView,RegisterView,ResetPasswordView,VerifyEmailView,WatchlistDetailView,WatchlistListView}`, `views/admin/__tests__/AdminOrgsView` (all under `web/src/`, suffix `.test.ts`).

**Before anything:** run all 39 on the branch point (`web-support-before`, one runner call with 39 `--file` arguments). This report is the "before" case set for the PR.

Commit after each of Tasks 2.1 to 2.4, with its implementation-log entry, after running the files that task touched.

### Task 2.1: Component stubs and teleported-DOM helpers

**Create `web/src/__tests__/stubs.ts`:**

```ts
// ABOUTME: Component stubs shared by the specs that mock vue-router or the MFA enrollment flow.
// ABOUTME: Loaded from inside each spec's own vi.mock factory or mount options.

import { defineComponent, h } from 'vue'

// Renders RouterLink as a plain anchor so a spec can assert the target in href.
export const RouterLinkAnchor = {
  name: 'RouterLink',
  props: ['to'],
  template: '<a :href="to"><slot /></a>',
}

export const MfaEnrollmentStub = defineComponent({
  name: 'MfaEnrollment',
  props: { enrolledMethods: { type: Array, required: true } },
  emits: ['enrolled', 'session-expired'],
  setup() {
    return () => h('div', { 'data-testid': 'mfa-enrollment' })
  },
})
```

**Create `web/src/__tests__/dom.ts`:**

```ts
// ABOUTME: DOM helpers for dialogs and selects that teleport their content to document.body.
// ABOUTME: Acting on a missing element throws, so a test cannot pass by doing nothing.

export function findTestId(id: string): HTMLElement | null {
  return document.querySelector<HTMLElement>(`[data-testid="${id}"]`)
}

function requireTestId(id: string): HTMLElement {
  const element = findTestId(id)
  if (!element) throw new Error(`no element with data-testid "${id}"`)
  return element
}

export function getInput(id: string): HTMLInputElement {
  return requireTestId(id) as HTMLInputElement
}

export function bodyText(): string {
  return document.body.textContent ?? ''
}

// Sets the value through the native setter so v-model sees the input event.
export async function setInputValue(id: string, value: string) {
  const input = getInput(id)
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(input, value)
  input.dispatchEvent(new Event('input', { bubbles: true }))
}

export async function clickTestId(id: string) {
  requireTestId(id).click()
}

// Removes what reka-ui portals leave in document.body.
export function cleanupPortals() {
  document
    .querySelectorAll('[data-reka-portal], [data-radix-popper-content-wrapper]')
    .forEach((element) => element.remove())
}

// jsdom lacks the pointer capture calls reka-ui makes when a Select opens.
export function stubPointerCapture(element: HTMLElement) {
  element.hasPointerCapture = () => false
  element.releasePointerCapture = () => {}
}
```

**Adopt.** In the 23 specs that declare the `RouterLink` object, make the `vi.mock('vue-router', …)` factory `async` and write `RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor`. Leave each factory's `useRoute` and `useRouter` as they are. Use `MfaEnrollmentStub` in `MfaSettingsCard.test.ts` and `MfaEnrollStep.test.ts`. Replace the local DOM helpers with imports in the nine specs that define them; keep `openRoleSelectAndGetOptions`, `openEcosystemSelect`, `clickOption`, `selectEcosystem` and `findAllTestId` local, calling `stubPointerCapture` where they polyfill. In `LoginView.test.ts` hoist the two identical `stepStubs` objects to one file-level constant.

**Do NOT** add a Vitest `setupFiles` entry, a shared `vi.mock` wrapper, or helpers used by only one spec.

### Task 2.2: Typed fixtures

**Create `web/src/__tests__/fixtures.ts`:**

```ts
// ABOUTME: Typed builders for the API shapes the specs fake, checked against the OpenAPI schema.
// ABOUTME: A spec passes the values its assertions depend on and the builder fills in the rest.

import type { components } from '@/lib/api/schema'

type Schemas = components['schemas']

export function makeOrg(overrides: Partial<Schemas['OrgEntry']> = {}): Schemas['OrgEntry'] {
  return { org_id: 'org-1', name: 'My Org', role: 'admin', suspended: false, ...overrides }
}

export function makeUser(
  overrides: Partial<Schemas['MeOutputBody']> = {},
): Schemas['MeOutputBody'] {
  return {
    user_id: 'u1',
    email: 'test@example.com',
    display_name: 'Test',
    is_site_admin: false,
    force_password_reset: false,
    has_password: true,
    orgs: [],
    ...overrides,
  }
}

export function makeCVEItem(overrides: Partial<Schemas['CVEItem']> = {}): Schemas['CVEItem'] {
  return {
    cve_id: 'CVE-2024-12345',
    description_primary: 'Test vulnerability description',
    cvss_v3_score: 9.8,
    epss_score: 0.975,
    severity: 'critical',
    date_modified: '2024-12-15T10:30:00Z',
    date_published: '2024-12-01T00:00:00Z',
    date_first_seen: '2024-12-01T00:00:00Z',
    cwe_ids: ['CWE-502'],
    exploit_available: false,
    in_cisa_kev: false,
    kev_ransomware_use: false,
    cvss_score_diverges: false,
    ...overrides,
  }
}

export function makeMember(
  overrides: Partial<Schemas['MemberEntry']> = {},
): Schemas['MemberEntry'] {
  return {
    user_id: 'user-001',
    email: 'alice@example.com',
    display_name: 'Alice Smith',
    role: 'member',
    joined_at: '2025-01-01T00:00:00Z',
    active: true,
    scim_exempt: false,
    ...overrides,
  }
}

export function makeInvitation(
  overrides: Partial<Schemas['InvitationEntry']> = {},
): Schemas['InvitationEntry'] {
  return {
    id: 'inv-001',
    email: 'pending@example.com',
    role: 'member',
    expires_at: '2025-01-08T00:00:00Z',
    created_at: '2025-01-01T00:00:00Z',
    ...overrides,
  }
}

export function makeGroup(
  overrides: Partial<Schemas['GroupEntry']> = {},
): Schemas['GroupEntry'] {
  return {
    id: 'grp-001',
    name: 'Engineering',
    description: 'Dev team',
    created_at: '2025-01-01T00:00:00Z',
    ...overrides,
  }
}

export function makeWatchlist(
  overrides: Partial<Schemas['WatchlistEntry']> = {},
): Schemas['WatchlistEntry'] {
  return {
    id: 'wl-001',
    name: 'Production Dependencies',
    description: 'Tracks production packages',
    item_count: 12,
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeWatchlistItem(
  overrides: Partial<Schemas['WatchlistItemEntry']> = {},
): Schemas['WatchlistItemEntry'] {
  return {
    id: 'item-001',
    item_type: 'package',
    ecosystem: 'npm',
    package_name: 'lodash',
    created_at: '2025-01-10T00:00:00Z',
    ...overrides,
  }
}

// A client result for a successful request.
export function ok(data: unknown) {
  return { data, error: undefined, response: { status: 200, ok: true } as Response } as any
}

// A client result carrying an RFC 9457 problem.
export function problem(status: number, type: string | undefined, detail: string) {
  return {
    data: undefined,
    error: { type: type ?? 'about:blank', status, detail },
    response: { status, ok: false } as Response,
  } as any
}
```

**Adopt, keeping each spec's own values.** Where a spec's defaults differ from the builder, keep a local function with the spec's existing name that passes them, so test bodies do not change:

```ts
import { makeWatchlist as buildWatchlist } from '@/__tests__/fixtures'

function makeWatchlist(overrides: Parameters<typeof buildWatchlist>[0] = {}) {
  return buildWatchlist({ id: 'wl-123', name: 'Production Deps', item_count: 3, ...overrides })
}
```

Compare every field of the old builder with the shared default before deleting it; every differing value goes in the local function. A field the old literal left out stays out unless the schema requires it (for example `makeCpeItem` passes `item_type: 'cpe'`, `ecosystem: undefined`, `package_name: undefined`).

**Values that differ from the shared defaults and must survive:**

| Spec | Values |
|---|---|
| `CveResultsTable` | its Log4j description |
| `CveDetailView` | keep its own detail builder (`makeCVEDetail`): both flags true, two CWEs, vector, affected products |
| `InviteMemberDialog` | `newuser@example.com` |
| `CreateWatchlistDialog` | name `My Watchlist`, description `Test description`, zero items, `updated_at` 1 January |
| `WatchlistDetailView` | `wl-123`, `Production Deps`, three items; the CPE item's 12 January date and Apache Log4j value |
| `AddItemDialog` | 1 January for both item types; the `vendor:product` CPE |
| `GroupMembersDialog` | group members and organization members stay separate builders |

**Retry responses in `client.test.ts`:** the POST answer is `makeWatchlist({ id: watchlistID, name: 'Edge', description: undefined, item_count: 0 })`, the PATCH answer `makeWatchlist({ id: watchlistID, name: 'Renamed' })`. The POST request body keeps its `null` fields.

`AdminOrgsView.test.ts` declares its own `type Schemas = components['schemas']`. The shared `ok` / `problem` add `response.ok` to `MfaEnrollment`'s results; that is intended.

**Fixture corrections (from the inventory's section 4):**

| Spec | Change |
|---|---|
| `MembersView`, `GroupMembersDialog` | members from `makeMember`; the role PATCH result is `{ user_id, role, active: true, scim_exempt: false }`; `GroupMemberEntry` literals typed with `satisfies` |
| `GroupsView`, `MembersView` | `setupAuthStore` builds `makeUser` / `makeOrg`, with no `as any` |
| `auth`, `guards`, `InvitationView`, `AppSidebar`, `OrgSuspendedBanner`, `ChangePasswordCard`, `MfaSettingsCard`, `AccountView`, `AdminOrgsView`, `auth-sign-in` | user literals from `makeUser` / `makeOrg`; `orgs: null as unknown as []` in the guards nil-slice test stays |
| `auth` "returns success and fetches user on successful login" | login result `data: { user_id: 'u1', pending: [] }` |
| `AdminOrgsView` | list rows carry `member_count: 1`, `last_activity_at: null`; PATCH results return the whole row `satisfies Schemas['AdminOrgResponse']` |
| `LoginView`, `RegisterView` | provider answers include `registration_mode: 'open'` |
| `CreateWatchlistDialog` "shows error on 403 tier limit" | `{ type: 'urn:cvert:error:tier-limit', status: 403, detail: 'watchlist limit reached for current tier' }`; assertion `toContain('watchlist limit reached')` |
| `client` retry tests | responses from `makeWatchlist` (no `null` fields); request bodies unchanged |
| `auth-sign-in`, `MfaEnrollment` | local `ok` / `problem` replaced by the shared ones |

**Do NOT change:** the `AddItemDialog` 422 fixture (it belongs to the validation-message fix that follows these PRs), or the two tests that fake a network failure by rejecting the client method (`GroupMembersDialog`, `WatchlistDetailView`): they cover the `catch` branch, which a resolved 503 would skip.

### Task 2.3: Teardown hygiene

| File | Change |
|---|---|
| `LoginView.test.ts`, `describe('OAuth buttons')` | `const locationDescriptor = Object.getOwnPropertyDescriptor(window, 'location')!` and an `afterEach` that calls `Object.defineProperty(window, 'location', locationDescriptor)`: Vitest installs an accessor, so restore the descriptor, not a value |
| `ForgotPasswordView`, `ResetPasswordView`, `VerifyEmailView` | delete `const mockFetch …` and `vi.stubGlobal('fetch', mockFetch)` (never used) |
| `RecoveryCodesDisplay` | save the property descriptors of `navigator.clipboard`, `URL.createObjectURL`, `URL.revokeObjectURL`; in `afterEach` redefine each, or `Reflect.deleteProperty` it when there was none |
| `MfaSettingsCard`, `ForcedPasswordStep`, `MfaEnrollStep` | `enableAutoUnmount(afterEach)` from `@vue/test-utils` |
| `MfaChallengeStep` | keep the early `both.wrapper.unmount()` (the second mount uses a new Pinia). `mountStep` pushes its wrapper onto a `mounted` list; `afterEach` runs `for (const w of mounted.splice(0)) if (w.exists()) w.unmount()` |
| `ResetPasswordView` | add `afterEach` to the `vitest` import |
| `AdminOrgsView` | `mockNoteChanged.mockReset()` in `beforeEach` |

Check for each: its specs pass and the `.log` has no `Vue warn`. For `AdminOrgsView`, break `web/src/views/admin/AdminOrgsView.vue` (`noteOrgSuspensionChanged(org.id)` → `if (!auth.activeOrgId) noteOrgSuspensionChanged(org.id)`): "updates the membership of an admin who suspends and unsuspends their own org" must now fail. Restore.

### Task 2.4: The 18 strengthened assertions

Titles do not change. For each row: write the assertion, run the spec green, then apply the break, run, see that row fail, restore. Breaks may be applied together when no two rows share a spec and a mechanism; each row's failing output line goes in the PR body.

**`CveDetailView.test.ts`** — add in the spec:

```ts
function scoreValue(wrapper: Awaited<ReturnType<typeof mountView>>, label: string) {
  return wrapper
    .findAll('[data-testid="score-card"]')
    .find((card) => card.find('span').text() === label)
    ?.find('[data-testid="score-value"]')
    .text()
}
```

| Test (within its describe) | Assertion | Break in `CveDetailView.vue` |
|---|---|---|
| displays the CVE ID as page title | `expect(wrapper.find('h1').text()).toBe('CVE-2024-12345')` | `{{ cve.cve_id }}` → empty |
| displays the status badge | `const header = wrapper.find('h1').element.parentElement!` then `expect(header.querySelector('[data-slot="badge"]')?.textContent?.trim()).toBe('Published')` | `{{ cve.status }}` → empty |
| displays published and modified dates | set `process.env.TZ = 'UTC'` in the test before mounting (restore in an `afterEach` in that describe, as the KEV describe does); `toContain('Published: Dec 1, 2024')` and `toContain('Modified: Dec 15, 2024')` | both `formatDate(…)` outputs → `?` |
| displays CVSS score | `expect(scoreValue(wrapper, 'CVSS')).toBe('9.8')` | `:value="cvssDisplay(cve)"` → `value="?"` (no colon) |
| displays KEV status | `expect(scoreValue(wrapper, 'KEV')).toBe('Yes')` | the KEV card's `:value="…"` → `value="No"` |
| shows exploit availability | `expect(scoreValue(wrapper, 'Exploit')).toBe('Yes')` | the Exploit card's `:value="…"` → `value="No"` |

**`CveResultsTable.test.ts`**

| Test | Assertion | Break in `CveResultsTable.vue` |
|---|---|---|
| truncates long descriptions | `expect(wrapper.find('tbody tr').findAll('td')[1]!.text()).toBe('A'.repeat(120) + '...')` | description interpolation → empty |
| formats the modified date | `process.env.TZ = 'UTC'` with restore; `expect(wrapper.find('tbody tr').findAll('td')[4]!.text()).toBe('Dec 15, 2024')` | date interpolation → `?` |

**`WatchlistListView.test.ts`** "truncates long descriptions": `expect(descCell.text()).toBe('A'.repeat(100) + '...')`. Break: `{{ truncate(wl.description, 100) }}` → empty.

**`MembersView.test.ts`**

| Test | Assertion | Break in `MembersView.vue` |
|---|---|---|
| shows role badges for each member | `expect(badges.map((b) => b.text())).toEqual(['owner', 'admin', 'member', 'viewer'])` | `{{ m.role }}` → `owner` |
| reverts role display and shows error when PATCH fails | keep the error check, add `expect(findTestId('role-select-trigger')?.textContent?.trim()).toContain('Admin')` | in the failure branch apply the new role to the row |

**`client.test.ts`** "reports nothing for other 403 problems or routes outside an org" — drive both requests through the describe's `startRequest`:

```ts
const finishOrg = await startRequest('tier-403', `http://localhost/api/v1/orgs/${orgID}/watchlists`)
await finishOrg(problemResponse(403, 'urn:cvert:error:tier-limit'))
const finishOutside = await startRequest('outside-org', 'http://localhost/api/v1/cves')
await finishOutside(new Response('{}', { status: 200 }))
expect(handler).not.toHaveBeenCalled()
```

Break in `client.ts`: every org 403 reports suspended.

**`guards.test.ts`** — keep each test's existing navigation and assertion (they check the real routes' titles) and append, inside the same test, a second navigation on its own router, because every app route has `meta.title`:

```ts
const unnamedOrUntitled = createRouter({
  history: createMemoryHistory(),
  routes: [{ path: '/', name: 'two-word-page', component: { render: () => null } }],
})
unnamedOrUntitled.afterEach(titleGuard)
await unnamedOrUntitled.push('/')
await unnamedOrUntitled.isReady()
expect(document.title).toBe('Two Word Page | CVErt Ops')
```

The fallback test appends the same with no `name` and `toBe('CVErt Ops')`. Its comment stays true for the `/login` half; shorten it so it does not claim that half verifies the fallback. Breaks in `router/index.ts`: `to.name.split('-')` → `'X'.split('-')`; the final `: 'CVErt Ops'` → `: 'Untitled'`.

**Row 16 first:** that false positive was established by reading only. Before editing, apply the fallback break and run the unchanged test: it must pass. Then strengthen it and show it failing under the same break.

**`MfaEnrollment.test.ts`** "restarts setup with a new QR code when the enrollment expired": the second setup answer is `{ qr_code_uri: TOTP_SETUP.qr_code_uri.replace('JBSWY3DPEHPK3PXP', 'NEWSECRETNEWSECRET'), secret: 'NEWSECRETNEWSECRET' }`; read `const first = wrapper.find('img[data-testid="totp-qr"]').attributes('src')` after `startTotp`, then after `submitCode` `expect(wrapper.find('img[data-testid="totp-qr"]').attributes('src')).not.toBe(first)`. Break in `MfaEnrollment.vue`: `qrDataUrl.value =` → `qrDataUrl.value ||=`.

**`CveSearchFilters.test.ts`**

"emits search on Enter key in search input":

```ts
const input = wrapper.find('input[type="search"]')
await input.setValue('openssl')
const enter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true })
expect(input.element.closest('form')).toBe(wrapper.find('form').element)
input.element.dispatchEvent(enter)
expect(enter.defaultPrevented).toBe(false)
// jsdom performs no implicit form submission, so submit the form as a browser would.
await wrapper.find('form').trigger('submit')

expect(wrapper.emitted('search')).toEqual([
  [{ query: 'openssl', severity: '', kevOnly: false, ransomwareOnly: false }],
])
```

Break: `@keydown.enter.prevent` on the search input. Run this break on its own and quote its failing line, so it is shown that swallowing Enter is caught.

"renders severity filter options" (keep the existing `Severity` text assertion): `expect(wrapper.findAll('#severity-filter option').map((o) => o.attributes('value'))).toEqual(['', 'critical', 'high', 'medium', 'low', 'unknown'])`. Break: delete the five severity `<option>`s.

**`CveScoreCard.test.ts`** "uses default styling when no severity provided": `expect(valueEl.classes()).toContain('text-foreground')`. Break: the default case returns `'text-red-600'`.

### Task 2.5: Break tests for the helpers, gate, PR

One production break per shared helper, each making a test that uses it fail; quote the line, restore.

| Helper | Break | Test that must fail |
|---|---|---|
| `RouterLinkAnchor` | `WatchlistListView.vue` name link `to` → `'/x'` | renders watchlist name as link to detail page |
| `MfaEnrollmentStub` | `MfaSettingsCard.vue` passes `[]` as `enrolled-methods` | reloads without a code screen when adding a second method |
| `findTestId` | `MembersView.vue` remove button `aria-label` → `Delete` | has accessible labels on remove member button |
| `bodyText` (`cleanupPortals` is teardown in the same spec; no assertion reads it) | `MembersView.vue` removes "lose access" from the remove dialog | shows confirmation dialog when remove is clicked |
| `setInputValue`, `getInput`, `clickTestId` | `AddItemDialog.vue` sends an empty `package_name` | submits package item correctly |
| `stubPointerCapture` | `MembersView.vue` drops the Viewer option | admin role Select dropdown includes admin, member, and viewer options |
| `makeUser` | `router/index.ts` drops the create-org redirect | redirects to /create-org when user has no orgs |
| `makeOrg` | `stores/auth.ts` `setOrgSuspended` leaves the flag unchanged | auth store setOrgSuspended updates the suspended flag of the matching membership |
| `makeCVEItem` | `CveResultsTable.vue` hides the KEV marker | marks only the rows in the CISA KEV catalog |
| `makeMember`, `makeInvitation` | `MembersView.vue` renders no invitation email | renders pending invitations section when invitations exist |
| `makeGroup` | `GroupsView.vue` renders no group name | renders groups table with data |
| `makeWatchlist` | `WatchlistListView.vue` renders no item count | displays item counts |
| `makeWatchlistItem` | `WatchlistDetailView.vue` renders no package name | renders items table with package items |
| `ok`, `problem` | `stores/auth.ts` `stepFailure` returns the fallback for an invalid code | auth store sign-in steps verifyMfa keeps the step on a wrong code |

Then: run all 39 specs (`web-support-after`); `test-targeted diff-cases --before <web-support-before.json> --after <web-support-after.json>` → `STATUS: SAME`; the `.log` free of `Vue warn` and stderr; `npm run type-check` and `npm run lint` clean; `git diff --stat origin/dev` shows only `web/` test files, `dev/plans/` and `dev/implementation-log/`. Astra review (at most three rounds), push, open the PR with the case diff, the break-test lines and the list of fixtures deliberately not changed. Report to the orchestrator.

**After this batch:** read the whole PR 2 diff once for a lost value: every old builder default must appear either in the shared builder or in that spec's local function.

---

## Phase 3 — Route-parameter specs

**Execution Status:** ✅ SHIPPED at `71199837` on 2026-12-14 (PR opening from `claude/test-audit-web-routes`).

Branch `claude/test-audit-web-routes` from `origin/dev` with Phase 2 on it. Two new files, in the style of `web/src/views/__tests__/CveSearchView.routing.test.ts`: a real memory router with the app's routes, rendered through `RouterView` as `App.vue` does, so a parameter change reuses the component. The existing specs mock `useRoute` with a plain object, under which the watches can never fire.

**Create `web/src/views/__tests__/CveDetailView.routing.test.ts`:**

```ts
// ABOUTME: Tests the CVE detail view against a real router, for navigation from one CVE to another.
// ABOUTME: The view is reused across the parameter change, so it must fetch and show the new CVE.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory, RouterView } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import type { components } from '@/lib/api/schema'
import { makeCVEItem } from '@/__tests__/fixtures'
import { routes } from '@/router'
import CveDetailView from '@/views/CveDetailView.vue'

type CVEDetail = components['schemas']['CVEDetail']
type Init = { params: { path: { cve_id: string } } }

const mockGET = vi.fn<(path: string, init: Init) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (path: string, init: Init) => mockGET(path, init),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

function detail(cveID: string): CVEDetail {
  return {
    ...makeCVEItem({ cve_id: cveID, description_primary: `Description of ${cveID}` }),
    affected_cpe_matches: [],
    cna_affected: [],
    affected_cpes: [],
    affected_packages: [],
    references: [],
  }
}

describe('CveDetailView with a router', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mockGET.mockReset()
    mockGET.mockImplementation((path, init) =>
      Promise.resolve(
        path === '/cves/{cve_id}'
          ? { data: detail(init.params.path.cve_id), error: undefined }
          : { data: undefined, error: { status: 404 } },
      ),
    )
  })

  it('fetches and shows the new CVE when the route changes to another CVE', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/cves/CVE-2024-0001')
    await router.isReady()
    const wrapper = mount(RouterView, { global: { plugins: [router] } })
    await flushPromises()
    // vm.$ is the component instance; vm itself is a new proxy on each findComponent.
    const first = wrapper.findComponent(CveDetailView).vm.$
    expect(wrapper.find('h1').text()).toBe('CVE-2024-0001')

    mockGET.mockClear()
    await router.push('/cves/CVE-2024-0002')
    await flushPromises()

    expect(wrapper.find('h1').text()).toBe('CVE-2024-0002')
    expect(wrapper.text()).toContain('Description of CVE-2024-0002')
    expect(wrapper.text()).not.toContain('Description of CVE-2024-0001')
    expect(mockGET.mock.calls.map(([path, init]) => [path, init.params.path.cve_id]).sort()).toEqual(
      [
        ['/cves/{cve_id}', 'CVE-2024-0002'],
        ['/cves/{cve_id}/fix-status', 'CVE-2024-0002'],
        ['/cves/{cve_id}/sources', 'CVE-2024-0002'],
      ],
    )
    // The same instance is still mounted, so the refetch came from the view's watch.
    expect(wrapper.findComponent(CveDetailView).vm.$).toBe(first)
  })
})
```

**Create `web/src/views/__tests__/InvitationView.routing.test.ts`:**

```ts
// ABOUTME: Tests the invitation view against a real router, for navigation from one invitation to another.
// ABOUTME: The view is reused across the parameter change, so it must load and show the new invitation.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory, RouterView } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import { routes } from '@/router'
import InvitationView from '@/views/InvitationView.vue'

type Init = { params: { path: { token: string } } }

const mockGET = vi.fn<(path: string, init: Init) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (path: string, init: Init) => mockGET(path, init),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

describe('InvitationView with a router', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mockGET.mockReset()
    mockGET.mockImplementation((_path, init) =>
      Promise.resolve({
        data: {
          org_name: `Org ${init.params.path.token}`,
          role: 'member',
          expires_at: '2026-12-31T00:00:00Z',
        },
        error: undefined,
      }),
    )
  })

  it('loads and shows the new invitation when the route changes to another token', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes })
    await router.push('/invitations/token-a')
    await router.isReady()
    const wrapper = mount(RouterView, { global: { plugins: [router] } })
    await flushPromises()
    const first = wrapper.findComponent(InvitationView).vm.$
    expect(wrapper.text()).toContain('Org token-a')

    mockGET.mockClear()
    await router.push('/invitations/token-b')
    await flushPromises()

    expect(wrapper.text()).toContain('Org token-b')
    expect(wrapper.text()).not.toContain('Org token-a')
    expect(mockGET.mock.calls).toEqual([
      ['/auth/invitations/{token}', { params: { path: { token: 'token-b' } } }],
    ])
    expect(wrapper.findComponent(InvitationView).vm.$).toBe(first)
  })
})
```

**Show each failing.** `CveDetailView.vue`: `watch(cveId, () => {` → `watch(() => 0, () => {`. `InvitationView.vue`: `watch(token, async () => {` → `watch(() => 0, async () => {` (its `immediate: true` is the view's only first load, so the watch must still run once). Run the new spec, quote the failing line, `git checkout -- <view>`.

**Gate:** both specs pass with no `Vue warn`; the checklist above. **Case count, without another full run:** `test-targeted diff-cases --before <last full 677-case report> --after <that same report> --after <the two new specs' report>` (repeated `--after` reports are unioned). Expected: `REMOVED: 0`, `ADDED: 2`, `STATUS_CHANGED: 0`, `STATUS: DIFFERENT` (exit 1). State 679 as the accounted total: 677 run plus 2 added.
