# Handoff: test audit, `internal/api` area — the units that wait for PR #409

**Status on 2026-12-14 at 22:15 UTC: every unit this handoff lists as waiting has shipped.** After PR #409 merged at `b4610e38`, the following merged into `dev`:
- API-U6f, PR #468, at `07292c55`;
- API-U6b, PR #478, at `59b2e36f`, without the null-byte change: PR #482 covers it, and whether to remove `TestNullByte_CVEEndpoint` is with Sam;
- the identity mocks on one shared key, with tests of the `iss` check, PR #484, at `5fed0ddb`;
- the shared-transport unit: the SCIM group and delivery worker tests in PR #489, at `770918eb`, and the MCP HTTP tests in PR #495, at `19522fbe`.

Three more of this session's pull requests merged into `dev` after that:
- the dry-run time limit test measured on the database clock, PR #500, at `b8f5c952` on 2026-12-14;
- the documentation command tests read CRLF checkouts, and the audit date range test checks its status, PR #602, at `bc7eaebc` on 2026-12-25;
- API timestamps in UTC whatever the server's time zone, a production change, PR #604, at `8cc57416` on 2026-12-25.

The plans record each one. No unit of the `api` area was assigned when this was written. The state below is as it stood at 11:31 UTC.

Session "Test audit: internal/api" (`ta-api`), a child of the orchestrator session "Test suite audit and performance plan" (`local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`, worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`). Written 2026-12-14 at about 11:35 UTC. The orchestrator's instruction, sent after it merged #426 (11:18 UTC): once U7 is ready, if nothing in the queue is free of PRs #409 and #419, update the handoff and stop until one of them merges. Nothing is free, so this session has stopped. The earlier handoff, `docs/handoffs/2026-12-14-test-audit-api-u4a-pilot-handoff.md`, is superseded; its queue has shipped or is listed below.

Campaign rules (read before any work): `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, live copy in the orchestrator's worktree. The ones that bite:
- Run only named tests, through the runner `test-targeted`. Never run `go test` on a DB-backed package directly, and never use `--whole-package`.
- Never restart Docker.
- Change only files of this area (`internal/api`), never `internal/testutil`.
- Never delete or weaken a test.
- Start no Claude agents except the toolsmith.
- Take every "before" case set from a run on the branch base.
- Report product defects; do not fix them in test PRs.

## Headline state (observed 2026-12-14 11:29-11:31 UTC)

- Worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-api-29b61f`, branch `claude/test-audit-api-handoff-2`, cut from `origin/dev` at `d2e21550`. This handoff, its log entry and three plan updates are its only commits; it is pushed with a PR to `dev` (the closing report names the number). `origin/dev` was at `cac4bbbe` (PR #419 merged after the branch was cut; the branch touches none of its files).
- Open PRs to `dev`: #409 (device-bound browser sessions; head `b01f2dad`, last updated 11:02 UTC) and #108 (old docs). PR #419 (agent-access MCP) **had merged**.
- No measurement worktrees (`git worktree list` showed none under `C:/w/`).
- No Codex turn running: `codex-collab group list` showed `cvert-testaudit-` with 0 running, 0 waiting. The last Astra brief used is `api-msg-024.md`.
- Merged branches of this session that still exist locally and on `origin`: `claude/test-audit-api-groups-adoption`, `claude/test-audit-api-u7-mock-google`. Delete them only if the orchestrator wants that.

## What shipped this session (all to `dev`, merged by the orchestrator)

| PR | Unit | Merge | Plan (status, evidence, deviations) |
|---|---|---|---|
| #347 | API-U2: smoke test on the shared database, feeds non-writers in parallel | `ac04f2da` | `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md` Phase 1 |
| #366 | API-U4a: test server, request and caller helpers, piloted on orgs tests | `3c6cfc3d` | `dev/plans/2026-12-14-test-audit-api-u4a-plan.md` |
| #374 | Corpus-seeded tests in parallel | `ea6a26b9` | `dev/plans/2026-12-14-test-audit-api-corpus-parallel-plan.md` |
| #383 | Drift guard: caller helpers against registration | `657b9d52` | `dev/plans/2026-12-14-test-audit-api-drift-guard-plan.md` |
| #397 | API-U1: corpus tests on the corpus template | `58efbcbc` | `dev/plans/2026-12-14-test-audit-api-u1-corpus-template-plan.md` |
| #411 | API-U3: mail tests on the shared SMTP sink | `0a389205` | `dev/plans/2026-12-14-test-audit-api-u3-shared-smtp-plan.md` |
| #416 | API-U11: three lockout tests on the real store | `def343d5` | `dev/plans/2026-12-14-test-audit-api-u11-lockout-real-store-plan.md` |
| #426 | Groups tests on the shared request and server helpers; fail-open log capture | `a2b038bb` | `dev/plans/2026-12-14-test-audit-api-groups-helper-adoption-plan.md` |
| #430 | API-U7: Google OAuth tests on `testutil.NewMockGoogle` (partial; see below) | `d2e21550` | `dev/plans/2026-12-14-test-audit-api-u7-mock-google-plan.md` |

This handoff's commit also records:
- the #426 and #430 merges in their plans, with the wording corrections from Astra's PR reviews (turns 22 and 24);
- the #347 merge in the U2/U6f/U6b plan's Phase 1 banner and table;
- Phases 2-3 of that plan as ⏸ deferred until #409 merges;
- that plan's revision through Astra plan rounds 3 and 4. Until now that revision lived only in this session's scratchpad. It adds the orchestrator's Tasks 2.4 and 2.5 (source: `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex/api-u6f-additions.md`).

**Decisions made this session that later work depends on** (the orchestrator records them in `dev/test-suite-audits/2026-12-14/DECISIONS.md`):
- No further request-helper adoption PRs in this campaign. The orchestrator's D10 outcome, based on #426's numbers: about 7% of a file's lines saved, no time saved, no defects found.
- Product defect reported, recorded by the orchestrator for Sam, not fixed here. The DB-backed login lockout never engages for an account whose stored email has capitals.
  - Registration stores the email as typed.
  - Login matches it exactly.
  - The lockout manager lowercases it.
  - `users.email` is a case-sensitive `text` column with a case-sensitive unique index.
  - Evidence: probe runs `api-u11-probe-mixedcase` and `-2` (lowercase: stored count 5 and locked; mixed case: count 0, no lock).
  - The probe was deleted, not committed. `TestDBLockout_CaseInsensitive`'s doc comment says it covers only a lowercase stored address.

## Waiting: everything left in this area is held by PR #409

PR #409 (https://github.com/scarson/CVErt-Ops/pull/409) is not a campaign PR. It changes the signature of `auth.IssueAccessToken` (`internal/auth/jwt.go:80`) and about thirty `internal/api` test files. The orchestrator's list is `CAMPAIGN.md` section 3, "PR #409". Every unit below changes at least one of those files. Each becomes pickable once #409 reads merged. If #409 is closed without merging, ask the orchestrator before starting any of them: the holds may lift, or its work may land another way.

**Which PR holds which file.** Checked against `gh pr view 409 --json files` at 11:34 UTC on 2026-12-14, with #409 at head `b01f2dad`. The other open PRs to `dev` (#433, #434, #108) touch none of these files. All paths are in `internal/api/`.

| Unit | File | Held by |
|---|---|---|
| API-U6f | `middleware_auth_test.go` | #409 |
| API-U6f | `middleware_site_admin_test.go` | #409 |
| API-U6f | `scim_audit_test.go` (Task 2.5) | free |
| API-U6b | `smoke_test.go` | free |
| API-U6b | `server_test.go` | #409 |
| Google fake removal | `oauth_google_test.go` | free |
| Google fake removal | `provider_sign_in_test.go` | #409 (and #409 changes `oauth_google.go`, which the tests exercise) |
| OIDC shared keys (same PR as the Google fake removal) | `oauth_oidc_test.go`, `disabled_account_test.go`, `provider_sign_in_test.go` | #409 |
| SD-14 | `scim_roles_test.go` | free; held by sequencing with the `store-data` session, not by a PR |
| (all) | `testserver_test.go`, the shared test-server helpers | #409 |

**The orchestrator's instructions for when #409 merges** (message after #430's merge):
- It sends one line when #409 merges, and one when #419 merges. #419 had already merged at 11:31 UTC.
- Start from a **fresh branch off `dev`**, because #409 changes `testserver_test.go` and the `IssueAccessToken` signature.
- Then do API-U6f and API-U6b as one or two PRs, as the plan has them (it has two, Phases 2 and 3), then the Google fake's deletion.
- SCIM audit Task 2.5 stays inside API-U6f: one fixture change does not earn its own PR and review round.

1. **API-U6f**, plan Phase 2: `middleware_auth_test.go`, `middleware_site_admin_test.go`, `scim_audit_test.go`.
   - The plan is reviewed (Astra rounds 3 and 4, both applied) and is in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`.
   - Before claiming it:
     - cut `claude/test-audit-api-u6f` from `origin/dev` after the merge;
     - recount the selection on that base (it was 110 names at `7314228e`);
     - check that #409's edits to the two middleware files did not move or change the tests the plan names;
     - take the before-run there.
   - Tasks 2.4 (poll `db.GetOrgAPIKey` for `last_used_at` in `TestRequireAuthenticated_APIKey_Valid`) and 2.5 (`t.Cleanup(aw.Flush)` in the SCIM audit fixture) came from the orchestrator. `scim_audit_test.go` is not on #409's list, but the orchestrator decided Task 2.5 stays in API-U6f.
2. **API-U6b**, plan Phase 3: `smoke_test.go`, `server_test.go`. Pickable after #409 and then API-U6f's PR have merged.
3. **The identity mocks share a key: one PR**, holding the Google fake removal and the generic OIDC shared keys (item 4). The orchestrator decided after #434 merged that both go in this one PR, because they are the same change in the same held files. No plan exists yet: write a short one and have Astra review it.

   The Google fake removal, the rest of API-U7 (Discoveries of the U7 plan):
   - Delete `googleMockServer`, `newGoogleMockServer` and the `newGoogleTestServer` wrapper in `oauth_google_test.go`.
   - Move `newGoogleSignIn` (`provider_sign_in_test.go`) to `testutil.NewMockGoogle` and `newGoogleTestServerAt`. #409 changes `provider_sign_in_test.go` and `oauth_google.go`, so re-read `newGoogleSignIn` after the merge.
   - The saving is the 6 remaining Google key generations of the provider subtests.
   - Break idea: a tampered nonce, as in U7.
4. **Shared keys for the generic OIDC mocks**, assigned by the orchestrator to the same PR as item 3. 14 calls build an independent RSA key each:
   - `oauth_oidc_test.go`: 12 `testutil.NewMockOIDC(t)` calls;
   - `disabled_account_test.go:367`;
   - `provider_sign_in_test.go:95`.

   `testutil.WithSharedKey` would share one. All three files are on #409's list. The orchestrator's two conditions for the plan:
   - A test that depends on two mocks having different keys keeps independent keys, and the plan names each such test. An example is a token signed by another issuer being refused.
   - The claim is structural (14 fewer key generations per run). A timing pair is reported but not relied on, as in #430.
5. **SD-14**, only when the orchestrator sequences it with the `store-data` session: move the seven `TestRoleRecompute_*` tests and `setupSCIMGroupWithMapping` from `scim_roles_test.go` to `internal/store`.

**Seams with #409.**
- After it merges, a branch cut before the merge stops building, because of the `IssueAccessToken` signature change. Merge `origin/dev` into the branch and carry on (the orchestrator's instruction).
- #409 also changes `testserver_test.go`, which holds the campaign's shared test-server helpers. After the merge, check that `newTestServer`'s default config still matches what the groups and orgs tests rely on: `JWTSecret` `testJWTSecret`, `RegistrationMode` `open`, `Argon2MaxConcurrent` 5, `MFAPendingTokenTTL` 5 minutes, `SSOEncryptionKey` `channelEncryptionKeyHex`.

## Files held by other work (check `gh pr list --base dev --state open --json number,title,files` before every unit)

- **PR #409's list:** `CAMPAIGN.md` section 3.
- **The fan-out-per-event work** (branch `claude/alert-fanout-on-event`): `alert_events_test.go`, `alert_events_feed_test.go`, `alert_events_expand_test.go`. Still held in `CAMPAIGN.md` at 11:31 UTC.
- **Released by #419's merge** (`b9583238`): `openapi_security_test.go`, `openapi_test.go`, `key_scope_inventory_test.go`. #409 still holds them.
- **Agent-access claims, released** (orchestrator, after #434 merged): `internal/ai/sanitize.go` was part of PR #382, and `openapi_spec.go` of the agent-guide PR #386; both merged. `openapi.json` is not claimed, but any API change regenerates it, so ask the orchestrator before a unit touches it. That session's next slice adds four MCP tools under `internal/mcpserver` and extends `mcp_test.go`, `mcp_transport_test.go` and `mcp_http_test.go`. It sends its file list when its PR opens.

## Operational guardrails from this session

- **Runner:** `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree root> --pkg ./internal/api --run-file <names> --label api-<unit>-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api`.
  - Add `--count 3 --race --timeout 900s` for the race run.
  - `diff-cases --before <log> --after <log>` gives `STATUS: SAME`, or `DIFFERENT` with exit 1.
  - A `pause` event marks a parallel test.
- **Astra:** `codex-collab send --name cvert-testaudit-api --message <brief>`, run in the background. It takes a Codex slot itself.
  - Fetch the reply with `codex-collab reply --name cvert-testaudit-api > .../codex/api-reply-NNN.md`.
  - Briefs are `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex/api-msg-NNN.md`; the next is 025.
  - Phrase briefs as correctness and regression review, never as an attack (global CLAUDE.md, Codex "flagged for possible cybersecurity risk").
- **Per PR:**
  - an Astra-reviewed plan;
  - a before-run on the base and an after-run, compared with `diff-cases`;
  - at least one break test, restored and checked with `git diff`;
  - race ×3;
  - `golangci-lint run --allow-parallel-runners ./internal/api/...`;
  - the PR, then an Astra PR review;
  - `gh pr checks <n> --watch` in the background;
  - once every job has passed on the final head, a READY line to the orchestrator with the head SHA and CI run.

  The orchestrator merges.
- **Log entries:**
  - Every commit gets its own `dev/implementation-log/YYYY-MM-DDTHHMMZ-<slug>.md`.
  - The name's time comes from `date -u`, never an estimate. Two earlier entries were named with estimated times; the orchestrator left them and had the true times recorded in a later entry.
  - A plan banner that names a work commit goes in a separate commit after it.
  - Never type a SHA from memory: read it with `git log -1 --format=%h`. This session once wrote an invented SHA into a log entry and caught it before committing.
- **Plan edits:** use the Edit tool. A multi-line Python heredoc counts as a helper tool under the toolsmith rule, and a scripted edit that asserts on exact text fails on any wording drift. If a script is used, it must check every replacement before writing anything, as this session's did.
- **Line endings:** the repo files check out CRLF. Normalise `\r\n` before regex edits. `sed -i` on one line is fine.
- **Timing on this host is noisy.**
  - Report the control test's change next to the package elapsed.
  - Do not credit a difference the control also shows.
  - State structural savings, such as RSA generations removed, apart from the timings.
- **Stale editor diagnostics:** trust `go vet ./internal/api/` and the runner, not the language server's "undefined" errors.

## Priority queue

1. Wait for the orchestrator's one-line message that #409 has merged. Read queued orchestrator messages first: its instructions win.
2. API-U6f (plan Phase 2), after #409 merges.
3. API-U6b (plan Phase 3), after API-U6f merges.
4. One PR, the identity mocks share a key: the Google fake removal and the generic OIDC shared keys (write the plan first).
5. SD-14, if the orchestrator sequences it.

## Adversarial review of this handoff

- **Round 1, naive fresh agent (2 applied):** added how to fetch an Astra reply and the next brief number. Spelled out what "held by #409" means and where its file list lives.
- **Round 2, recency bias (2 applied):** added the orchestrator's D10 decision and the lockout defect, both from earlier in the session and absent from the plans' headlines.
- **Round 3, seams (3 applied):**
  - #419 merged while this was written; its files are now released, but #409 still holds them;
  - the `IssueAccessToken` build break after #409;
  - the `newTestServer` default-config recheck after #409 changes `testserver_test.go`.
- **Round 4, operational guardrails (2 applied):** the never-type-a-SHA rule, from the near-miss this session; plan edits with the Edit tool, under the toolsmith rule.
- **Round 5, loss-averse (1 applied):** the revised U6f/U6b plan lived only in the scratchpad. It is now committed in `dev/plans/`.
- **Round 6, dependency on a non-campaign PR (1 applied):** every remaining unit depends on a PR whose owner is not in contact with the campaign. Added the closed-without-merge branch ("ask the orchestrator"), so a successor does not start held work on the assumption that the hold lifted.
- **Round 7, unassigned scope (1 applied):** the generic OIDC shared-key idea is marked a candidate needing the orchestrator's decision, not queued work.
- **Final full pass:** no further findings.

## Continuation prompt

```
# CVErt-Ops test audit: internal/api units after PR #409

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 11:29-11:31 UTC, except where an entry below says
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-api-29b61f  (clone https://github.com/scarson/CVErt-Ops)  branch claude/test-audit-api-handoff-2, cut from origin/dev d2e21550; handoff commits on top  — pushed, PR to dev opened by this session
   repo   origin/dev  tip cac4bbbe  — PR #419 had merged
   PR     #409 in scarson/CVErt-Ops  — open, head b01f2dad, all eleven checks green at 11:35 UTC (orchestrator); holds every remaining unit's files
   PR     #419 in scarson/CVErt-Ops  — merged as b9583238
   PR     #434 in scarson/CVErt-Ops  — merged as d5c25cf9 (the first version of this handoff)
   PR     #437 in scarson/CVErt-Ops  — the stable subtest name in list_contract_test.go plus this handoff update; open, awaiting CI and the orchestrator's merge
   PR     #426, #430 in scarson/CVErt-Ops  — merged as a2b038bb, d2e21550
   PR     #108 in scarson/CVErt-Ops  — open (old docs, not campaign work)
   branches  claude/test-audit-api-groups-adoption, claude/test-audit-api-u7-mock-google  — merged, still present
   worktrees  none under C:/w/
   codex   group cvert-testaudit- in codex-collab  — 0 running, 0 waiting; last brief api-msg-024
   messages  orchestrator local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52  — UNVERIFIED for anything sent after 11:34 UTC; it had said it will send one line when #409 merges; no questions to it were open

1. You are the session that owns the `api` area of the CVErt-Ops test-suite
   audit (Sam's campaign, run by the orchestrator above). Read, in order:
   CLAUDE.md; dev/test-suite-audits/2026-12-14/CAMPAIGN.md (live copy in
   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3),
   section 3 for held files; this handoff,
   docs/handoffs/2026-12-14-test-audit-api-after-pr-409-handoff.md;
   dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md (Phases 2-3).
2. Read the orchestrator's queued messages; its instructions win over this
   list. If PR #409 is still open and the orchestrator has given no other
   work, stop and wait. If #409 closed without merging, ask the orchestrator
   before starting anything.
3. Once #409 has merged: start from a fresh branch off origin/dev (the
   handoff's "Which PR holds which file" table lists each unit's files).
   API-U6f (plan Phase 2, SCIM audit Task 2.5 included; recount the selection
   on the new base, recheck the named tests after #409's edits), then API-U6b (Phase
   3), then one PR in which the identity mocks share a key: the Google fake
   removal and the 14 generic OIDC mock calls on a shared key, keeping
   independent keys for any test that needs them (write and Astra-review a
   short plan first). One PR at a time; each gets the per-PR checks in the handoff's
   guardrails and a READY line to the orchestrator before the next.
```
