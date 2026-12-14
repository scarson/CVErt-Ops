# Test audit: internal/api requests off the shared default transport — plan

**Goal:** The SCIM group tests (`scim_groups_handler_test.go`) send no request through `http.DefaultClient`, and the delivery worker test (`deliveries_test.go`) does not fall back to the default transport. Their parallel DELETE tests get bodyless 204 answers, which another test's server close can break. The MCP HTTP site is the deferred Phase 2. The other sites in the package are under Discoveries.
- On Go 1.27.5, the transport puts the connection of a bodyless response in the idle pool (`net/http/transport.go:2552-2568`, `PutIdleConn(nil)` at `:2469-2481`) before it hands the response to `RoundTrip`. From the transport's side, the connection is already idle while the caller still waits for the response.
- A close of the idle connections (`:949-960`, `errCloseIdleConns` at `:1082`) can then reach `roundTrip` before the response does (`:3114-3126`). If the response is already available, `roundTrip` prefers it, so the failure is intermittent.
- Any `httptest.Server.Close` in another test calls `CloseIdleConnections` on `http.DefaultTransport` (`net/http/httptest/server.go:515`). It can close that in-flight connection, and the request fails with `http: CloseIdleConnections called`.
- ta-infra reproduced this in PR #470, with the probe test `internal/testutil/reroute/reroute_test.go:130` (`TestTo_SurvivesCloseIdleConnectionsOnTheDefaultTransport`).

Every test keeps its name, its assertions and its parallelism.

**Architecture:** Test-only.
- **Phase 1 (PR #489) changes `internal/api/scim_groups_handler_test.go` and, on the orchestrator's instruction after the plan review, `internal/api/deliveries_test.go`.** As planned, it first changed only the SCIM file: The orchestrator sequenced it at 2026-12-14 21:15 UTC: the agent-access session is starting a slice that changes `internal/api/mcp_http_test.go`, so that site waits.
- The MCP site is Phase 2. PR #485's merge (`be2ab52d`) released `mcp_http_test.go`, and it is its own PR after #489.
- Where a helper has the test server, it sends through that server's own client (`ts.Client()`), whose transport only that server closes.
- Where a helper has only an endpoint URL, it uses a clone of the default transport (`http.DefaultTransport.(*http.Transport).Clone()`), owned by the calling test and closed in `t.Cleanup`.

**Tech Stack:** Go 1.27 `net/http`, `net/http/httptrace`, the campaign runner `test-targeted`, and the toolsmith tool `go-tests-reaching`.

**Source:** assigned by the orchestrator on 2026-12-14, after PR #470. Its evidence:
1. a temporary probe, not committed: an `httptrace.ClientTrace` `PutIdleConn` hook that calls `http.DefaultTransport.(*http.Transport).CloseIdleConnections()` when its error is nil, around the bodyless request repeated a few hundred times. Failures before, 0 after, following the pattern of PR #470's probe;
2. the case set of the tests that reach the helpers, before and after, SAME;
3. Astra review.

One PR.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, `gpt-6.3-astra`, cross-model, turn 32): "revise the probe to exercise the actual helper, narrow the selection to the group fixture, and account for the additional default-client sites … no further plan-review round is needed for those corrections". All applied.
**Overall:** Phase 1 shipped: PR #489 (https://github.com/scarson/CVErt-Ops/pull/489), the SCIM sites and the delivery worker test client, merged at `770918eb` on 2026-12-14. Phase 2 shipped: PR #495 (https://github.com/scarson/CVErt-Ops/pull/495), the MCP HTTP helpers at `1e93403a` and one shared `newOwnTransport` at `436d0431`, merged at `19522fbe`. **2/2 phases shipped.**

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — SCIM group requests off the default transport, probe, PR | ✅ Shipped | `b63bd75c`, `c673ce01` | probe 113/500 failed before, 0/500 after; 32 cases SAME; race 96; PR #489 merged at `770918eb` |
| 2 — MCP HTTP requests off the default transport | ✅ Shipped | `1e93403a`, `436d0431` | probe 50/300 failed before, 0/300 after; 15 cases SAME; race 45; PR #495 merged at `19522fbe` |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11).
- Phase 1 Step 1: `goimports` added the probe's `net/http/httptrace` import to `scim_groups_handler_test.go`, without the `// PROBE` marker. The instrumentation was therefore removed by `git checkout` of the file, and the three-site fix and its doc comment were then applied to the clean file.

### Discoveries
- Other uses in `internal/api` tests, found while planning, and reported to the orchestrator. The EPSS site is not changed; the delivery site was added to Phase 1.
  - `check_integration_test.go:218` wraps `http.DefaultTransport` in `testutil.NewURLRewriteTransport` for an EPSS feed fetch. That response carries a body, compressed CSV (`:199-219`), so it is not exposed in the same way.
  - **`TestRotateAndReplay_RecoversChannel` (`deliveries_test.go:902-962`) is exposed** (Astra turn 32). **Resolved in PR #489 at `c673ce01`**, on the orchestrator's instruction.
    - The fix: `newDeliveryTestClient(t)` gives the worker a client with its own transport.
    - The probe, 500 `notify.Send` calls with that client: 61 fail with `CloseIdleConnections called` before, 0 after; the hook runs 500 times each.
    - Case set SAME (4 cases); race 12; lint 0.
    - It is parallel, and it built an `http.Client` with a nil `Transport`, which fell back to `DefaultTransport` (`net/http/client.go:206-211`).
    - The notification worker kept that client and sent with it (`internal/notify/worker.go:94-96,337-341`, `webhook.go:149`).
    - Its receiver answers 200 with no body (`channel_signing_secret_test.go:296-305`), so a send could fail before the fix.
    - A grep for `http.DefaultClient` misses it. `git grep -nE 'http\.Client\{|http\.Default(Client|Transport)' -- 'internal/api/*_test.go'` finds it.

## Context the executor needs

Line numbers are from `origin/dev` at `c506a1a1`; re-read each before editing.

- **`scim_groups_handler_test.go`:**
  - `scimRequest` (`:94-111`) sends every SCIM group request through `http.DefaultClient.Do` (`:108`). It has 32 call sites, in 21 group tests.
  - Two more uses pass `http.DefaultClient` to `sendSCIMRawBody`: `:603` (duplicate-attribute rejection) and `:643` (`patchSCIMGroupRaw`). Their answers carry JSON bodies, so they are not exposed in the same way, but they move too: the file then uses no shared client.
  - The server's own client fits here (Astra turn 32). `httptest.Server.Start` builds its own transport (`net/http/httptest/server.go:319-341`), and only that server closes it (`:518-524`). The fixture's cleanups run after its tests and subtests. Both clients follow redirects, have no cookie jar and no timeout. `scim_users_test.go:100-119` already does this.
  - The fixture `scimGroupTestEnv` keeps its server in `env.ts` (`:26-34`, created at `:75`).
  - The DELETE tests get a bodyless 204: `TestSCIMDeleteGroup_CascadesMembers` (`:475-`), `_RecomputesRoles`, `_Idempotent` (`:498,535,551`). All are parallel.
- **`mcp_http_test.go`** (released by PR #463's merge):
  - `connectWithKey` (`:261-266`) wraps `http.DefaultTransport` in its recorder (`:263`). The SDK client's `notifications/initialized` is answered with a bodyless 202.
  - `rawPost` (`:270-296`) and one request in the fix-status subtest (`:587`) use `http.DefaultClient`. Their responses have bodies, but they share the same transport, so they move too: one rule for the whole file.
  - `connectWithKey` and `rawPost` have only an endpoint string, so they use a transport clone. The fix-status subtest has `f.ts`, so it uses `f.ts.Client()`.
- **Any other use.** Before editing, run `grep -n 'http.DefaultClient\|http.DefaultTransport' internal/api/*_test.go`.
  - Record each other site, and whether its response can be bodyless, in Discoveries.
  - Fix only these two files' sites unless the orchestrator widens the scope.
- **Holds:** check `gh pr list --base dev --state open --json number,title,files` for both files. None was held at 2026-12-14 21:25 UTC.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs".

## Phase 1 — SCIM group requests off the default transport, probe, PR

**Execution Status:** ✅ SHIPPED at `b63bd75c` and `c673ce01` on 2026-12-14 (PR #489 merged at `770918eb`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

- [x] **Step 0: selection and before-run.**
  - Run `go-tests-reaching --dir <worktree>/internal/api --func newSCIMGroupTestEnv --add TestRoleRecompute_SingleGroup --out <runs/api>/api-dt-names.txt`.
    - Use the fixture, not `scimRequest`: `scim_users_test.go:100` has a method of the same name.
    - Expected: 22 names and 32 cases; 96 passes under `--count 3`.
  - Freeze the selection before adding the probe.
  - Before-run on the branch base (label `api-dt-before`): PASS.
- [x] **Step 1: probe, red. It drives the actual helper, through temporary code that is never committed.**
  - **Instrumentation in `scimRequest`.** A package variable `scimProbeTrace *httptrace.ClientTrace`, declared in the probe file. When it is set, `scimRequest` attaches it right before the send: `req = req.WithContext(httptrace.WithClientTrace(req.Context(), scimProbeTrace))`.
    - The instrumentation is identical before and after the fix. Only the helper's client expression changes between the two measurements.
  - **The probe test**, `internal/api/zz_dt_probe_test.go`, is serial, because it closes the process-wide pool.
    - It builds one `newSCIMGroupTestEnv` and one nonexistent group UUID. It sets `scimProbeTrace` to a hook that, on `PutIdleConn(nil)`, increments an atomic counter and calls `http.DefaultTransport.(*http.Transport).CloseIdleConnections()`, and clears it in `t.Cleanup`.
    - It then runs 500 iterations, each a synchronous subtest, so `require.NoError` in the helper ends only that iteration. Each iteration sends `env.scimRequest(t, http.MethodDelete, "/Groups/"+missing, nil)`, closes the body at once, and requires status 204, `resp.ContentLength == 0` and `len(resp.TransferEncoding) == 0`. A 204 normally omits the `Content-Length` header, so the test does not require it.
  - **Recorded separately:** attempts; successful 204s; pooling callbacks; failed iterations whose output contains `CloseIdleConnections called`; any other failure.
  - **Before** (label `api-dt-probe-before`): expect matching failures, and pooling close to the attempt count. A zero-failure baseline is inconclusive; rerun with more iterations.
- [x] **Step 2: the fix.**
  - `scimRequest` sends with `env.ts.Client().Do(req)`, and `:603` and `:643` pass `env.ts.Client()`.
  - A doc comment on `scimRequest` says why, in one sentence: another test's server close cannot reach the test server's own transport.
  - **After** (label `api-dt-probe-after`), with the same instrumentation and probe: 0 matching failures and 0 other failures, with the pooling callback having run.
  - Then remove the instrumentation and the probe file, and confirm with `git diff` and `git status` that only the fix remains.
- [x] **Step 3: after-run** (label `api-dt-after`, same names): PASS, `diff-cases` SAME.
- [x] **Step 4:** `--count 3 --race` on the names (label `api-dt-race3`). Then `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [x] **Step 5:** Commit with a log entry, then this plan's banner with its own entry.
  - PR to `dev` titled `test(api): SCIM group tests off the shared default transport`. Expected after-run: 22 names, 32 cases, SAME; race: 96 passes.
  - The body covers:
    - the cause, with the Go source lines;
    - the probe and its counts before and after, saying the probe was not committed;
    - the case set;
    - race and lint;
    - any other site found;
    - the Astra review.
  - Then watch CI in the background and send the ready line.

Do NOT: change `internal/testutil` (the reroute package is ta-infra's); change an assertion; make a test serial; touch other files.

## Phase 2 — MCP HTTP requests off the default transport

**Execution Status:** ✅ SHIPPED at `1e93403a` and `436d0431` on 2026-12-14 (PR #495 merged at `19522fbe`; CI passed every job on head `436d0431`; claimed 2026-12-14T21:59Z, branch `claude/test-audit-api-mcp-transport`, base `origin/dev` `770918eb`, which contains PR #485's merge `be2ab52d`)

When released, on a fresh branch off `dev`, re-read the file first, because that slice changes it. Then:
- `connectWithKey`'s recorder gets a clone of `http.DefaultTransport` as its base, with `t.Cleanup(clone.CloseIdleConnections)`;
- `rawPost` uses a cloned transport;
- the fix-status subtest's request uses `f.ts.Client()`.

The evidence is as in Phase 1:
- the probe sends 300 `notifications/initialized` posts, which the endpoint answers 202 with no body, through `connectWithKey`'s transport: failures before, 0 after;
- the selection from `go-tests-reaching --func connectWithKey --func rawPost --include-file mcp_http_test.go`, SAME;
- race, lint, and Astra review.
