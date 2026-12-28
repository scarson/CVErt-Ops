# Handoff: test audit, `internal/api` area — API-U4a pilot and the units after it

Session "Test audit: internal/api" (`ta-api`), a child of the orchestrator session "Test suite audit and performance plan" (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`, worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`). Written 2026-12-14 at about 08:20 UTC, when Sam went to bed; the orchestrator decides overnight and records decisions in `dev/test-suite-audits/2026-12-14/DECISIONS.md`.

Campaign rules (read before any work): `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` (live copy in the orchestrator's worktree). The ones that bite: run only named tests, through the runner `test-targeted`, never `go test` on a DB-backed package directly and never `--whole-package`; never restart Docker; change only files of this area (`internal/api`), never `internal/testutil`; never delete or weaken a test; start no Claude agents except the toolsmith; Codex turns only with a reserved slot (below).

## Headline state (observed 2026-12-14 08:15-08:20 UTC)

- Worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-api-29b61f`, branch `claude/test-audit-api-u4a`. Its pilot commits: `a80f195a` (commit 1), `7690b4d6` (commit 2); this handoff and the plan update are committed on top and pushed. Branch base `9c8596bc`; `origin/dev` was at `49caa068`, 65 commits ahead. None of the pilot's files changed on `origin/dev` in between (`git diff --stat 9c8596bc origin/dev -- internal/api/orgs_test.go internal/api/testserver_test.go <the seven caller files>` was empty).
- No PR open for API-U4a. Open PRs to `dev` then: #361 (web), #355 (CI on PRs to dev), #344 (docs), #108 (old docs).
- No measurement worktrees left (`C:/w/u4a-c1`, `C:/w/u4a-c2` were removed; `git worktree list` showed none under `C:/w/`).
- No Codex turn running for `cvert-testaudit-api`. Since 08:02 UTC `codex-collab` itself enforces the campaign's Codex slots (guardrails below).
- Merged earlier this session: PR #336 (inventory), #337 (claimed-files section), #347 (API-U2, merge commit `ac04f2da`, 07:48 UTC).

## What shipped this session

| Artifact | Where |
|---|---|
| Inventory and findings for `internal/api` | `dev/test-suite-audits/2026-12-14/inventory-internal-api.md` (PRs #336, #337) |
| API-U2: `TestSmokeHealthz` on `NewTestDB`, eight feeds tests parallel | PR #347, merged; plan `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md` Phase 1 |
| API-U4a pilot commits 1 and 2 | branch `claude/test-audit-api-u4a`; plan `dev/plans/2026-12-14-test-audit-api-u4a-plan.md` (status, results, deviations and discoveries are there; read it, this doc does not repeat it) |

## In flight: API-U4a, Phase 4 of its plan

Done: paired timing (results table in the plan: within noise at 24 slots; possibly a small saving at `GOMAXPROCS=4 -parallel 4`; inconclusive under host load), four of five break tests (quoted in the plan), case sets SAME.

Still to do, in order:

1. `git merge origin/dev` into the branch (plain merge, not rebase), then rerun the 51 orgs tests and the 12 external callers once to confirm they still pass on the new base (names files `runs/api/api-u4a-names.txt`, `runs/api/api-u4a-callers.txt`).
2. Break test **wrong org**: in `internal/api/testserver_test.go`, `firstUser`'s return, `OrgID: org.ID.String()` → `OrgID: uuid.New().String()`; run `TestGetOrg_Success` and `TestUpdateOrg_AsOwner`; expected 403 in each; restore with `git checkout -- internal/api/testserver_test.go`.
3. Decide the two setup statements the conversion did not strengthen (`TestResendInvitation_AlreadyAccepted` ignores its acceptance status, `TestResendInvitation_RequiresAdmin` ignores its membership-insert error): either strengthen them in this PR (require success; strengthening is allowed) or name them as left for API-U6d. Plan Deviations says which applies.
4. `golangci-lint run --allow-parallel-runners ./internal/api/...` (expect 0 issues).
5. Commit 3: the plan's banners and table naming `a80f195a` and `7690b4d6`, with its own implementation-log entry (the handoff commit already covers part of this; check what the plan still says).
6. PR to `dev`, title `test(api): test server, request and caller helpers, piloted on orgs tests`. Body: `CAMPAIGN.md` section 10 items, plus the orchestrator's (a) elapsed of every orgs test at base, c1, c2 with sums and medians (use the plan's results; state plainly "within noise at 24 slots, inconclusive"), (b) case sets (`test-targeted diff-cases`), (c) one line per converted test on why it depends on no registration or login side effect, and the three left as they are (`TestCreateOrg_Success` keeps real register and login because it asserts the login response; `TestCreateOrg_Unauthenticated`, `TestGetInvitation_NotFound` need no caller), (d) the break tests; and, as the orchestrator asked, that registration's verification-mail attempt no longer happens in `TestCreateInvitation_EmailFailureDoesNotBlock` and that the test never asserted it. Since PR #355, CI may run on PRs to `dev`; read the checks once the PR is open.
7. Astra PR review (codex-collab takes the slot). Then report the PR and the numbers to the orchestrator (SendMessage to `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`) and stop: the orchestrator decides API-U4b to U4f on these numbers.

If the orchestrator has meanwhile given different instructions for the pilot, they win.

## Ready to dispatch after the pilot (orchestrator's order of 2026-12-14)

- **API-U6f** (`middleware_auth_test.go`, `middleware_site_admin_test.go`) and then **API-U6b** (`smoke_test.go`, `server_test.go`): plan `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, Phases 2 and 3. Both were revised after Astra's round 2 and need **one more Astra plan-review round** before either is claimed (the plan's Plan review line says so). The API-U6f branch's first commit records Phase 1's merge SHA `ac04f2da` in that plan, with its own log entry. API-U6b starts after API-U6f merges.
- **API-U11** (new unit, `lockout_test.go` only), after API-U6f: the orchestrator's decision: run `TestDBLockout_CaseInsensitive`, `_DifferentEmails`, `_AdminUnlockWorks` against the real store from `testutil.NewTestDB`, same names; "different emails" uses two emails, one locked and one not; "admin unlock" calls the store method the admin handler calls and shows the next login is allowed; "case insensitive" locks through mixed-case variants. Break tests: remove email normalisation (CaseInsensitive red), make the failure count global (DifferentEmails red), make unlock a no-op (AdminUnlockWorks red). Other `TestDBLockout_*` tests that need the fake (store errors) stay on it; say which and why.

## Deferred items

- **Corpus tests in parallel (part of API-U1) and TestGetCVE_* (API-3): assigned** by the orchestrator at about 08:20 UTC as the next small PR right after the pilot. PR #353 is on `dev` (`49caa068`), so `SeedCorpus` and `GoldenPatch(t, "nvd", ...)` no longer call `t.Setenv`. Add `t.Parallel` to their callers in files no other work holds; per test, check nothing else forbids it (`t.Setenv`, `t.Chdir`, `CaptureDefaultLog`, a package variable it writes, a registry it mutates). Evidence: before-and-after timing of the named tests, the case set, one `--count 3 --race` run, lint; no break test needed. Astra may review it together with the next plan in one turn. Files not held: `cves_fix_status_test.go`, `check_integration_test.go`; `cves_test.go` was released by #331's merge but the contract session's later "contract follow-ups" PR will take it again, so a unit touching it goes in quickly and stays small. Accepted decision for `TestGetCVEFixStatus_SeededCorpus`: on the corpus clone, compare `fixed_at` with the stored `cve_fix_first_seen` row and keep the `first_seen` source check; break test: make the handler return the published date.
- **API-U4b to U4f:** wait for the orchestrator's decision on the pilot's numbers.
- **Candidate unit, store placement (store inventory finding SD-14):** the seven `TestRoleRecompute_*` tests in `internal/api/scim_roles_test.go:67-230` call only `db.RecomputeSCIMRole` (a store method) and the file-local helper `setupSCIMGroupWithMapping` (`scim_roles_test.go:46`); nothing else from `internal/api`. Moving them, with the helper, to `internal/store` is about 170 lines, one file each side; it changes CI shards (both packages are split by name) and needs the `store-data` session to receive them. Not now: the orchestrator sequences it with `store-data` after the pilot.
- **API-U3 (SMTP sink), API-U7 (OIDC/GitHub fakes):** wait for `ta-infra` helpers H4 and H3 on `origin/dev`.
- **Dropped:** API-U9 (dry-run timeout; the test stays as it is).
- **For Sam, not this session:** API-10 (lockout sleep), API-19 (34 store methods without direct tests, with `store-data`), API-20 (23 security event types no API test names).

## Files held by other work (check `gh pr list --base dev --state open --json number,title,files` before every unit)

When last relayed (about 08:20 UTC): `alert_events_test.go`, `alert_events_feed_test.go`, `alert_events_expand_test.go` (fan-out-per-event work); the contract session's coming "contract follow-ups" PR on the watchlist tests (`watchlists_item_upkeep_test.go` included), `cves_test.go`, `ingest_test.go`, `alert_list_params_test.go` and any other alert list test file, plus a new query-string middleware in `internal/api/server.go` (merge `origin/dev` before targeted runs once it lands). Released: `check_test.go`, `middleware_tier_test.go`, `org_ratelimit_test.go`, `whoami_test.go`, `alert_rules_dry_run_unsaved_test.go`, `alert_rules_test.go`, `dry_run_failure_test.go`, `key_scope_inventory_test.go`, `openapi_test.go` (PR #335 merged 08:02 UTC; it changed `watchlists.go`, `key_scope.go`, `contract.go`, `server.go`, `openapi_spec.go`). Contract PRs changed asserted behaviour (problem types on version-check 503s and cursor refusals, whole-day `date_to`, 422 for `package_name` without ecosystem, refusal of unknown `last_match_state` and rule status, 413 for oversized JSON); a failure in those areas after a merge goes to the orchestrator, not fixed here. Take every "before" case set from a run on the branch base.

## Operational guardrails from this session

- **Codex slots (rule changed at 08:02 UTC):** `codex-collab` enforces the campaign's limit itself for the `cvert-testaudit-` group: `start` and `send` take a slot and wait for one; nothing is reserved or released by hand any more (the `mkdir` slot directories are retired). The final block starts with `SLOT_WAIT: <seconds>`; `STATUS: SLOT_TIMEOUT` (exit 6) after 120 minutes means nothing launched, run it again. `codex-collab group list` shows holders. Astra session: `codex-collab` name `cvert-testaudit-api` (`/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab send --name cvert-testaudit-api --message <file>`), brief files under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex/api-msg-NNN.md` (last used: 006).
- **Runner:** `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree root> --pkg ./internal/api --run-file <names> --label api-<unit>-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api`. In its logs a `pause` event marks a parallel test. `diff-cases` gives `STATUS: SAME` or `DIFFERENT` (additions count as different).
- **Plans:** written with `superpowers-plus:writing-plans-enhanced` into `dev/plans/`, reviewed by Astra instead of `plan-review-cycle` (recorded as a deviation in each plan). Each work commit has its own `dev/implementation-log/YYYY-MM-DDTHHMMZ-<slug>.md` entry; the plan's SHA-bearing banner update is a separate commit with its own entry. A PR the orchestrator merges early can strand a later push (PR #336 merged before its second commit; it needed a follow-up PR #337): confirm a PR's state before pushing more to it.
- **Timing on this host is noisy** (CPU often 90-100 % from other work). Compare code states in adjacent alternating runs from separate worktrees, report medians, record CPU load and `test-targeted slots`, and say "within noise" plainly when it is.
- **Stale language-server diagnostics** after `origin/dev` merges: trust `go vet ./internal/api/` and the runner, not the editor's "undefined" errors.

## Priority queue

1. Finish API-U4a (In flight, steps 1-7).
2. The corpus-parallel PR (Deferred items, now assigned).
3. Astra round 3 on the API-U6f/U6b plan; then API-U6f; then API-U6b.
4. API-U11.
5. Candidate: the TestRoleRecompute_* move (SD-14), when the orchestrator sequences it.
6. API-U4b to U4f, if the orchestrator decides so.

## Adversarial review of this handoff

- **Round 1, naive fresh agent (2 findings applied):** added the Astra session name and brief-file numbering; spelled out the runner command and the `pause` meaning.
- **Round 2, recency bias (2 applied):** added API-U11's full requirements and the fix-status decision, both from mid-session messages.
- **Round 3, seams (3 applied):** API-U2's merge SHA belongs in the API-U6f branch; PR #355 means CI may now run on `dev` PRs; PR #353 merged but the orchestrator still assigns the corpus unit.
- **Round 4, operational guardrails (1 applied):** the early-merge hazard (PR #336 / #337) added to guardrails.
- **Round 5, loss-averse (1 applied):** the two setup statements the mechanical conversion did not strengthen, which the plan's Step 2 promised, are now an explicit step and a plan deviation.
- **Round 6, measurement validity under host load (1 applied):** the pilot result is stated as "within noise at 24 slots; inconclusive", with the reason (serial email test carries the container start; concurrent DB runs during the c2 runs), so the next session does not turn it into a saving claim.
- **Final full pass:** no further findings.

## Continuation prompt

```
# CVErt-Ops test audit: finish API-U4a pilot (internal/api)

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 08:15-08:20 UTC, except where an entry below says
   otherwise. The world may have moved since — finding that it did is the
   normal case, not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - Per repository listed: what is checked out, is the working tree clean,
     what is the tip, is the handed-off commit on a remote, do the named
     branches and worktrees still exist?
   - Per PR listed: open, merged, or closed-unmerged; merged as what commit;
     what do its checks say?
   - Per other live thing listed: still as described?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so the handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand, or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win — confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right and this document is stale. Everything else
   here — decisions, rationale, seams, deferral conditions — still stands.
   State having moved usually means work described as pending has already
   landed; that is not a reason to redo it. If it moved in a way this document
   does not account for — unfamiliar commits, a force-push, someone else's work
   in flight — stop and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-api-29b61f  (clone https://github.com/scarson/CVErt-Ops)  branch claude/test-audit-api-u4a  pilot commits a80f195a, 7690b4d6 plus the handoff commit on top  — clean, pushed
   repo   origin/dev  tip 49caa068  — 65 commits ahead of the branch base 9c8596bc; none touched orgs_test.go, testserver_test.go or the external caller files
   PR     none open for API-U4a  — not yet created
   PR     #347 in scarson/CVErt-Ops  — merged 07:48 UTC as ac04f2da (API-U2)
   PR     #353 in scarson/CVErt-Ops  — merged (SeedCorpus t.Setenv removal by ta-infra); orchestrator still to assign the corpus unit
   PR     #355 in scarson/CVErt-Ops  — open (CI on PRs to dev)
   worktrees  none under C:/w/  — the two measurement worktrees were removed
   codex   group cvert-testaudit- in codex-collab  — slots taken by codex-collab itself since 08:02 UTC; cvert-testaudit-api held none (codex-collab group list)
   messages  orchestrator local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52  — UNVERIFIED for anything sent after 08:15 UTC (read your queued messages first; its instructions win)

1. You are the session that owns the `api` area of the CVErt-Ops test-suite
   audit (Sam's campaign, run by the orchestrator above). Read, in order:
   CLAUDE.md; dev/test-suite-audits/2026-12-14/CAMPAIGN.md (live copy in
   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3);
   docs/handoffs/2026-12-14-test-audit-api-u4a-pilot-handoff.md (this
   handoff); dev/plans/2026-12-14-test-audit-api-u4a-plan.md (status,
   results, deviations, discoveries).
2. Finish API-U4a: the "In flight" steps 1-7 of the handoff (merge
   origin/dev, rerun the two names files once, the wrong-org break test,
   decide the two unstrengthened setup statements, lint, the plan's banner
   commit with its log entry, PR to dev with the orchestrator's items (a)-(d),
   Astra PR review; codex-collab takes the Codex slot itself). Report the PR and the numbers
   to the orchestrator with SendMessage and stop until it answers.
3. Then follow the handoff's priority queue (API-U6f/U6b plan round 3,
   API-U6f, API-U6b, API-U11), one PR at a time, each handed to the
   orchestrator before the next.
```
