# Test-suite audit, `infra` area — handoff 2

> **Date:** 2026-12-14.
> **Author:** the `infra` child session of the test-suite audit (session name "ta-infra").
> **Follows:** `docs/handoffs/2026-12-14-test-audit-infra-handoff.md`, the morning's handoff, with the session's earlier history. It stays as written.
> **Campaign rules (binding):** `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`.
> **Orchestrator:** session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` ("Test suite audit and performance plan"). It assigns units, merges PRs, and decides while Sam is away.

## Headline state (observed 2026-12-14T20:26Z, by checks run then)

- **Worktree:** `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-infra-e3d524`, the only infra worktree.
- **Branch:** `claude/test-audit-reroute-flake`, recut at 20:26Z from `origin/dev` at `c11efe56` (PR #464). It has no commits of its own apart from this handoff's commit. It was not yet pushed when observed; it is pushed with the handoff.
- **Untracked, deliberately uncommitted:** `internal/testutil/reroute/zz_repro_test.go`, a temporary reproduction test, described below. A copy is in `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/reroute-flake/`.
- **Open PRs from this session:** none. These ten merged, merge commits as observed:

  | PR | Merge commit | Merged at (UTC) | What |
  |---|---|---|---|
  | #418 | `28d35a1f` | 10:58 | MockOIDC options |
  | #420 | `a8cfe5a4` | 11:03 | exported `NewFixtureClient` |
  | #423 | `9af85aaf` | 11:17 | CI: one standalone vet, 10-minute timeout, govulncheck pinned |
  | #427 | `97a03968` | 11:20 | INFRA-26, classified not-found |
  | #438 | `e94590e0` | 11:47 | fixture transport's exact caller-header check |
  | #440 | `47549d13` | 11:52 | INFRA-12, Ryuk test parallel, with its own Ryuk session |
  | #446 | `e3d9d54d` | 12:15 | golden feed servers |
  | #447 | `d51eb130` | 14:45 | `internal/testutil/reroute` |
  | #453 | `00938fe5` | 15:12 | bulk CVE helpers |
  | #457 | `e11086a6` | 15:30 | `internal/testutil/defaultlog` |

- **Host sleep:** the host slept from about 12:27 to 14:45Z and again from about 15:48 to 20:17Z. Any timing that spans those windows is void.

## What shipped this session since handoff 1

Each unit has a plan in `dev/plans/2026-12-14-*.md`, now marked ✅ SHIPPED with its merge SHA, and an implementation-log entry in `dev/implementation-log/2026-12-14T*`:
- **#418:** `mockoidc-options-plan.md`.
- **#446:** `golden-feed-servers-plan.md`. Per-feed fixture servers that refuse and record unexpected requests and credential headers; `seedcorpus.go` fails a seed on a refused request.
- **#447:** `reroute-transport-plan.md`. A stdlib-only `reroute.To(serverURL)`. `store-data` converted the nine `redirectTransport` copies, at 54 sites, in PR #452.
- **#453:** `bulk-cve-builder-plan.md`. `IngestCVEs`, `ApplyEPSSScores` and `SetModifiedCanonical`. Adoption is the orchestrator's decision, after the fan-out PR.
- **#457:** `default-log-plan.md`. A stdlib-only `defaultlog.Preserve` and `Replace`. `CaptureDefaultLog` now uses `Replace`. All 14 hand-made logger swaps are now converted: one in PR #455, the rest in #460 and #461.

The four units without plans have log entries only:
- #420: `T1051Z-exported-fixture-client`, `T1057Z-...-review-round-1`.
- #423: `T1100Z`, `T1101Z`, `T1102Z`, `T1108Z-ci-...`.
- #427: `T1108Z-container-tests-classify-inspect-errors`.
- #440: `T1141Z-ryuk-test-runs-in-parallel`.

#438's log entry is `T1137Z-fixture-transport-exact-caller-headers`.

## In flight: the reroute CI flake (the orchestrator's top item)

**Failure.** `TestTo_LeavesTheCallersRequestUnchanged` failed once in CI under `-race`, on someone else's docs-only PR #458:
- run 49323739890, job 151773770567 ("Test: Other"), 15:42:19Z;
- `reroute_test.go:127: RoundTrip http://127.0.0.1:42941/feed?page=1: net/http: HTTP/1.x transport connection broken: http: CloseIdleConnections called`.

At 15:44Z, `gh run view --job --log` printed only "still in progress". Fetch the log again.

**Cause, read in the Go 1.27.5 source; not yet reproduced:**
- In `net/http/transport.go`, `(*persistConn).readLoop`, branch `if !hasBody || bodyWritable`, the read loop calls `tryPutIdleConn(rc.treq)`, putting the connection in the idle pool, before `rc.ch <- responseAndError{res: resp}`, an unbuffered send.
- `httptest.Server.Close` calls `http.DefaultTransport.CloseIdleConnections()` (`net/http/httptest/server.go:515`). That closes every idle connection with `errCloseIdleConns` (`transport.go:948-960`).
- If it lands between those two steps, `(*persistConn).roundTrip` takes `case <-pcClosed`. Its one non-blocking check of `resc` finds nothing, so it returns `mapRoundTripError(...)`, which wraps as "HTTP/1.x transport connection broken" (`transport.go:2412`).
- `reroute`'s tests fit exactly: they are parallel, the target server answers 200 with no body, each test's cleanup closes two servers, and every `reroute.To` forwards through the one `http.DefaultTransport`.

**Exposure:**
- Every user of `http.DefaultTransport` that receives a bodyless response (`WriteHeader` alone, 204, 304, HEAD) in a test that can overlap another test's `httptest.Server.Close` is exposed. That includes the nine old `redirectTransport` copies, `NewFixtureClient`, `NewURLRewriteTransport` and `http.DefaultClient`.
- The 54 sites converted in #452 therefore have the same exposure as before; `reroute` did not make it worse.
- Responses with a body are not exposed: the connection is pooled only after the body reaches EOF, after `RoundTrip` returned.

**Reproduction so far** (logs in `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`):
- **Windows, natural:** 500, 5,000, 20,000 and 3,000 runs at various `-cpu` and `-race` settings. Not one hit this error. High counts hit ephemeral-port exhaustion instead ("Only one usage of each socket address"; `reroute-repro-*.txt`). The 20,000-run took 16,044 s, spanning the sleep, so its timing is void.
- **Targeted:** `zz_repro_test.go`, `TestReproCloseIdleRace`, runs 3,000 bodyless round trips through `reroute.To` while a goroutine loops `http.DefaultTransport.CloseIdleConnections()`. The controls are a response with a body and a private transport. On Windows: 0 hits, with port errors. On Linux at 20:25Z (`wsl-reroute/targeted.txt`): 0 of 3,000 in every arm. The likely reason is that a tight loop keeps `closeIdle` set, so connections are never pooled. The window is a few instructions.
- **An earlier WSL background run never executed, and is void.** The script lacked Go on `PATH`; the relaunch also did not take effect, then spanned the sleep.

**Next steps:**
1. **Reproduce on Linux with Go 1.27.5.** In WSL, `~/.local/share/mise/installs/go/1.27/bin/go` is 1.27.5; `go/1.27.4/` is 1.27.4. The step script `wsl-reroute-step.sh`, copied in `runs/infra/reroute-flake/`, takes a label and `go test` arguments, and writes `runs/infra/wsl-reroute/<label>.txt`. Change its `PATH` line to the `1.27/` directory.
   - **The natural rate:** `go test -race -count=N -run 'TestTo_' ./internal/testutil/reroute`, with a large N, and `-cpu=24` if useful. Run as a hidden background process for anything over 2 minutes.
   - **A better targeted repro:** call `CloseIdleConnections` at a controlled moment, or rely on many parallel tests closing servers, rather than a tight loop.
   - **Report** the rate and the cause to the orchestrator. It asked for both, and said any run spanning a sleep is void.
2. **The proposed fix,** which was told to the orchestrator at 20:27Z before any change, as it required. `reroute.To` would forward through its own `http.DefaultTransport.(*http.Transport).Clone()`, not the shared default, so no `httptest.Server.Close` can reach its connections. For the 54 callers it changes only which connection pool their requests use: the pool's connections end when the test server closes them. Wait for the orchestrator's go-ahead.
   - **The alternative** is test-only: give the target server a body. It hides the race in `reroute`'s own tests and leaves the callers exposed.
   - **Evidence for the fix:** a before-and-after natural rate on Linux. A deterministic internal test that `To`'s next hop is not `http.DefaultTransport`. A break, restoring the shared default, that the rate or that test catches. The 54 callers' packages unaffected: named adapter tests that use `reroute.To`.
3. **Delete `zz_repro_test.go`** before committing the fix.

### Update, 20:27Z: the orchestrator approved the fix, with conditions

This replaces "wait for the orchestrator's go-ahead" in step 2 above. The orchestrator accepted the cause as read from the source, to be confirmed by the Linux reproduction. It approved the fix in the package: `reroute.To` forwards through its own clone of the default transport. Its conditions:

1. **Reproduction first, with a rate,** on Linux under `-race`. Run both the package's own `TestTo_` tests and the targeted reproduction, then the same after the fix. If the natural rate is too low to show a difference in a reasonable count, say so and rely on the targeted reproduction, which must go from failing to never failing. The targeted repro got 0 of 3,000 at 20:25Z, so it first needs a design that actually hits the window.
2. **Connections and goroutines.** State what happens to a clone's connections and goroutines when the test ends, since each `To` call makes a transport that nobody closes. Show that the `httptest` server closing ends them, or that they end at the idle timeout, and that nothing in the repository that checks for leaked goroutines or connections trips. If `To` should return something a caller can close, say so; do not change its signature for the 54 callers without telling the orchestrator first.
3. **Behaviour unchanged.** `reroute.To`'s documented behaviour stays the same: every request goes to the one server, and path, query, headers and `Host` are kept, on a copy. Case sets SAME for the nine converted packages by name: epss, ghsa, kev, mitre, msrc, nvd, osv, redhat and `internal/ingest`.
4. **A package comment** says why it does not use `http.DefaultTransport` directly, citing the Go source lines, so nobody "simplifies" it back.
5. **The wider exposure, recorded where the next author will find it.** Count, by helper, the sites using `NewFixtureClient`, `NewURLRewriteTransport` or `http.DefaultClient` in a test with a parallel sibling that closes an `httptest` server, and a handler that answers without a body. Report the count. Whether they get the same treatment is the orchestrator's decision, not part of this PR.

Process as usual: plan, Astra review, PR. The lint-rule assessment for `slog.SetDefault` comes after this. The orchestrator compacted its context at 20:27Z and committed its own handoff.

### Update, 20:32Z: a reproduction that opens the window on purpose

The orchestrator proposed one, and it was checked against the source at 20:33Z:
- **The hook sits in the gap.** In Go 1.27.5, `readLoop`'s `tryPutIdleConn` closure (`net/http/transport.go:2469-2481`) calls `trace.PutIdleConn(nil)` right after `pc.t.tryPutIdleConn(pc)` succeeds. In the bodyless branch, that runs before `rc.ch <- responseAndError{res: resp}`, on the read-loop goroutine, inside the gap.
- **The test.** Attach `httptrace.ClientTrace{PutIdleConn: func(err error) { if err == nil { http.DefaultTransport.(*http.Transport).CloseIdleConnections() } }}` to a request for a bodyless response through `reroute.To`, with `httptrace.WithClientTrace(ctx, trace)`. The close then lands in the gap every time, with no second goroutine.
- **Expected rate.** `roundTrip` then races between the closed-connection signal and the response, so expect a rate well above 0 and below 1, not a certainty.
- **After the fix, a regression test.** The hook must still call `CloseIdleConnections` on `http.DefaultTransport`, as `httptest.Server.Close` does, and with the private clone the request must survive every time.
- **A probe for condition 5.** The same hook, run through `NewFixtureClient` and `NewURLRewriteTransport`, shows whether each is exposed, before counting their bodyless sites.
- **Keep the natural-rate Linux run under `-race` as well,** but the PR no longer depends on it.
- **If neither reproduces it:** no fix merges for an unreproduced cause. Write up what was tried, and the orchestrator records the item as open.

The orchestrator's own record of this item is `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-6.md` on `dev`.

## Queue after the flake

- **The forbidigo assessment**, an assessment for the orchestrator and not yet a task. Can the pinned golangci-lint (`v2.15.0`, `.github/workflows/ci.yml` Lint job) forbid `slog.SetDefault` in `_test.go` files outside `internal/testutil/defaultlog`, and at what cost in configuration and false positives? Check the repository's `.golangci.yml`, whether `forbidigo` is enabled or available in v2.15.0, how to scope it to test files with an exclusion for `defaultlog`, and how many current hits there are (should be 0 after #460 and #461).
- **The `dev/testing-pitfalls.md` section 9 bullet:** deferred until the fan-out PR merges (handoff 1, "Not assigned").
- **The `-trimpath` note:** the golden servers and `SeedCorpus` find fixtures through `runtime.Caller`, so they would fail under `go test -trimpath`. CI does not use the flag. Write one sentence in `goldenfeedserver.go` or `seedcorpus.go` only if already changing that file. Not a task.

## Operational guardrails (still binding)

- **Tests:** run only named tests, through `C:/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <wt> --pkg <pkg> --run <Name> --label <L> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra`.
  - Never a whole database-backed package. A stdlib-only package may use `--whole-package`.
  - Plain `go test` is allowed for nested subtest filters, and for the reroute stress runs the orchestrator allowed.
  - Compare runs with `test-targeted diff-cases`.
- **Hard limits:**
  - never restart Docker;
  - start no Claude agents except the toolsmith;
  - change only `internal/testutil`, the docker test, `.github/workflows/ci.yml` and this session's docs;
  - never delete or weaken a test.
- **Independent reviewer:** Astra, via `C:/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab send --name cvert-testaudit-infra --message <brief.md>`.
  - The reply goes to `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-infra/turn-0NN.reply.md`; turns up to 042 are used. Briefs go in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\infra-turn-0NN.md`.
  - Tell Astra the worktree is read-only for it: no database tests, no docker, never touch the volume `cvert-check-ingest-pgdata`, and cite file:line.
  - Phrase briefs as correctness reviews.
  - Do not switch branches while a turn runs; Astra reads the worktree.
- **Each unit:**
  1. a plan following the Living Document Contract (block in the scratchpad's `ldc.md`, or copy it from any `dev/plans/2026-12-14-*-plan.md`);
  2. Astra plan review until no blocker;
  3. TDD;
  4. breaks for each check;
  5. race;
  6. lint with `--allow-parallel-runners`;
  7. the work commit, then a separate plan-banner commit;
  8. a PR to `dev` with the evidence;
  9. Astra PR review;
  10. the ready line to the orchestrator.

  Do not poll CI; the ccd_pr monitor wakes the session.
- **Windows and WSL:**
  - WSL commands go in a script file, run with `wsl.exe -d Ubuntu-24.04 -e bash <script>`; long runs go in a hidden `Start-Process`.
  - The script sets `PATH` to the mise Go directory itself.
  - A sed-and-restore break must keep the code compiling: replace a call with `_ = var`.
  - GNU grep does not read `\t` as a tab.
- **Timings:** void across host sleeps. Check `date -u` before and after.

## Seams

- **reroute fix, store-data's conversions:** #452 converted 54 sites to `reroute.To`. A fix inside `To` reaches all of them with no further conversion. A test-only fix would not.
- **reroute fix, existing `CaptureDefaultLog` and `NewFixtureClient` users:** they also share `http.DefaultTransport`. `NewFixtureClient` lives in `testutil`, so the same private-clone fix could apply to it later. The flake does not require that, and it is a separate decision for the orchestrator.
- **The bulk helpers (#453):** no caller uses them yet. The migration notes (numeric IDs, notify's `lowID`) are in `bulk-cve-builder-plan.md`, for whoever converts after the fan-out PR.

## Adversarial review of this handoff

- **Round 1, naive fresh agent:** added the runner, Astra and WSL paths in full, and where the reproduction files live (in the worktree and in the state folder). 2 findings applied.
- **Round 2, recency bias:** brought in #438 and #440 from mid-session, which had no plans, and the `-trimpath` note. 2 applied.
- **Round 3, seams:** added the 54-caller seam and the `NewFixtureClient` seam. 2 applied.
- **Round 4, operational guardrails:** added the WSL `PATH` rule, the `_ = var` break rule and the timings-void rule. They are also in the papercuts log, dated 2026-12-14. 3 applied.
- **Round 5, loss-averse:** the reproduction script was only in the session scratchpad. It is copied to the state folder. 1 applied.
- **Round 6, session-specific — a reproduction that was claimed but never ran:** this session reported "Linux reproduction running" while the script had failed. So the step script now writes `go version` and the start and end times into its output, and the handoff marks that run void. 1 applied.
- **Full pass:** no new findings.

## Continuation prompt

```
# CVErt-Ops test audit (infra): reroute CloseIdleConnections flake

0. Ground yourself before doing anything else. The state below was observed at
   2026-12-14T20:26Z. The world may have moved since — finding that it did is
   the normal case, not an anomaly.

   Answer these before acting, using whatever commands your environment
   provides. An error or an empty result is information, not a malfunction: a
   missing remote branch usually means it merged and was deleted.
   - Repository: what is checked out in the worktree below, is the tree clean
     apart from the one untracked reproduction file, what is the tip, and is
     the branch on the remote?
   - PRs: is any PR open from a claude/test-audit-* branch of this session? Has
     a PR changing internal/testutil/reroute/reroute.go merged since?
   - Messages: read any queued messages from the orchestrator first; it may
     have answered the fix proposal or reassigned the work.

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so absence of a tip from dev
     is not absence of the work.
   - A PR's state settles only whether that PR merged; when it disagrees with
     dev's contents, the contents win — confirm a change is really absent
     before re-creating it.

   Then reconcile: where this prompt and live state disagree about anything
   volatile, live state is right. Decisions, rationale and the cause analysis
   still stand. State having moved usually means work already landed; that is
   not a reason to redo it. If it moved in a way not accounted for here —
   unfamiliar commits on the branch, someone else's change to reroute — stop
   and ask the orchestrator rather than improvising.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-infra-e3d524
          (clone github.com/scarson/CVErt-Ops)  branch claude/test-audit-reroute-flake
          cut from origin/dev c11efe56; handoff commits only on top, pushed;
          untracked internal/testutil/reroute/zz_repro_test.go
   PRs    none open from this session; #418 #420 #423 #427 #438 #440 #446 #447
          #453 #457 all merged (merge SHAs in the handoff doc)
   ci     run 49323739890 job 151773770567 — the failure; its log was not yet
          available at 15:44Z
   orchestrator  local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52 — at 20:27Z it
          accepted the cause (pending the Linux reproduction) and approved the
          fix in the package on five conditions, listed in the handoff doc's
          "Update, 20:27Z"; it then compacted its own context

1. Read docs/handoffs/2026-12-14-test-audit-infra-handoff-2.md in the worktree.
   It is authoritative: the cause with Go source lines, exposure, what was tried,
   guardrails, and the binding campaign rules it points to.
2. Reproduce first, deterministically: rewrite the targeted repro to use an
   httptrace.ClientTrace PutIdleConn hook that calls
   http.DefaultTransport.(*http.Transport).CloseIdleConnections() when its
   error is nil, on a request for a bodyless response through reroute.To.
   Go 1.27.5 calls that hook inside the gap (transport.go:2469-2481; see the
   handoff doc's "Update, 20:32Z"). Expect a failure rate between 0 and 1. Also
   take a natural rate on Linux (WSL Ubuntu-24.04, Go 1.27.5 at
   ~/.local/share/mise/installs/go/1.27/bin, the step script copied to
   C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/reroute-flake/
   with its PATH line fixed) of the package's own TestTo_ tests under -race, as
   a hidden background run in one unbroken stretch, checking date -u before and
   after. If neither reproduces it, merge no fix: write up what was tried for
   the orchestrator.
3. The fix (reroute.To forwarding through its own clone of
   http.DefaultTransport) is approved on the five conditions in the handoff
   doc's "Update, 20:27Z": a before-and-after rate on Linux under -race for
   both the package's tests and a targeted repro that must go from failing to
   never failing; what happens to each clone's connections and goroutines; the
   documented behaviour unchanged, with case sets SAME in the nine converted
   packages; a package comment citing the Go source on why not
   http.DefaultTransport; and a count, by helper, of the wider exposure. Do not
   change To's signature without telling the orchestrator first. Usual unit
   process (plan, Astra review, TDD, PR). Delete zz_repro_test.go before
   committing.
4. Then the forbidigo assessment the orchestrator asked for, then the queue in
   the handoff doc.
```
