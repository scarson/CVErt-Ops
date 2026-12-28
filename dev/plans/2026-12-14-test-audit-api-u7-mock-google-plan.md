# Test audit: API-U7, Google OAuth tests on testutil.NewMockGoogle — plan

**Goal:** The Google OAuth tests in `internal/api/oauth_google_test.go` use the shared `testutil.NewMockGoogle` (PR #418) instead of the file's own `newGoogleMockServer`, which generates a 2048-bit RSA key per call. `NewMockGoogle` signs with one shared key per test binary. Every test keeps its name and its assertions.

**Architecture:** Test-only, `internal/api/oauth_google_test.go`. `newGoogleTestServer` is split: the new `newGoogleTestServerAt(t, db, issuerURL)` builds the server, and `newGoogleTestServer(t, db, mock)` becomes a one-line wrapper. The fake and the wrapper stay for the one caller in `provider_sign_in_test.go`, which PR #409 holds, and go in a small follow-up after #409 merges.

**Tech Stack:** Go 1.27 `testing`, `testutil.NewMockGoogle`, the campaign runner `test-targeted`.

**Source:** finding in `dev/test-suite-audits/2026-12-14/inventory-internal-api.md` (36 RSA key generations per api run); `testutil.NewMockOIDC` options and `NewMockGoogle` from PR #418 (`28d35a1f`, D8 unit 8). Assigned by the orchestrator on 2026-12-14. The evidence it asked for: the case set SAME; a timing pair with a control; `--race --count 3`; a break showing a test still fails when the mock issues a wrong claim; and any caller in a file held by #409 or #419 left alone and named.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, `gpt-6.3-astra`, cross-model, turn 23): "ready to execute after replacing the proposed claim break, correcting the net RSA saving to ten, and explicitly preserving the invite-only fixture; no further plan-review round needed"; applied
**Overall:** 2/2 phases shipped. PR #430 (https://github.com/scarson/CVErt-Ops/pull/430) merged at `d2e21550` on 2026-12-14, after CI passed every job on head `b6b6815c`. The unit is not complete: the package's Google fake stays for `provider_sign_in_test.go` until PR #409 merges (Discoveries).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Google tests on `NewMockGoogle` | ✅ Shipped | `97c5890d` | 38 cases SAME; break red; PR #430 merged at `d2e21550` |
| 2 — Runs, lint, PR | ✅ Shipped | `b6b6815c` | timing pair, race ×3, lint 0; PR #430 merged at `d2e21550` |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11).
- Phase 1 Step 4: the break fails at `oauth_google_test.go:294` (status 400, want 302), not `:281-282`; the builder split in Step 1 moved the file's lines down. It was restored with `sed` on the same line, not the Edit tool.
- Phase 2 Step 1: the timing pair is the Phase 1 before and after runs (`api-u7-before` 11:18:08Z, `api-u7-after` 11:19:00Z), as Step 1 allows; no `api-u7-timing-*` runs exist.

### Discoveries
- Follow-up once PR #409 (device-bound sessions, https://github.com/scarson/CVErt-Ops/pull/409, which holds `provider_sign_in_test.go`) merges: delete `googleMockServer`, `newGoogleMockServer` and the `newGoogleTestServer` wrapper, and move `newGoogleSignIn` in `provider_sign_in_test.go` to `testutil.NewMockGoogle` and `newGoogleTestServerAt`. That saves the 6 remaining Google key generations of the provider subtests.

## Context the executor needs

- **The fake** (`oauth_google_test.go:27-110` at `origin/dev` `28d35a1f`):
  - `googleMockServer{server, privateKey, mu, nextNonce}`, with `setNonce` and `getNonce`.
  - `newGoogleMockServer(t)` generates an RSA key and serves `/.well-known/openid-configuration`, `/jwks` (kid `test-key-1`) and `/token`. It advertises `/auth` in discovery but answers it with `http.NotFound`, as `NewMockGoogle` does; neither has a userinfo endpoint, because the callback reads the ID token from the exchange (`oauth_google.go:61-98`).
  - Its token endpoint returns `access_token` `goog_test_access_token` and an ID token with `iss`, `sub` `google-sub-12345`, email `guser@example.com`, `email_verified` true, `aud` `test-google-client-id`, `exp`, `iat` and the nonce.
  - No test reads the access-token value (`grep -rn goog_test_access_token internal/api` finds only the fake).
- **`testutil.NewMockGoogle(t) *MockOIDC`** (`internal/testutil/mock_oidc.go:243-`): the same discovery, JWKS (`RS256`, `sig`, kid `test-key-1`), claims (`iss` from the mock's host, `sub`, `email`, `email_verified` true, `aud`, one-hour `exp`, `iat`, per-mock nonce), token type and expiry, plus one key shared across the binary (`sync.Once`). Its contract test is `internal/testutil/mock_oidc_test.go:313-348`. It sets the Google identity through the unexported `withIdentity`, so an `internal/api` test cannot rebuild it with other claims through the exported options (`WithClaims` refuses identity claims).
  - `Server *httptest.Server`, with cleanup registered; `SetNonce(string)`.
  - Its access token is `mock_access_token`.
  - `NewMockOIDC(t, opts...)` builds an independent mock with options: `WithClaims`, `WithKeyID`, `WithAuthorizationPath`, `WithKeySetPath`, `WithSharedKey`.
- **Callers of the fake:**
  - 11 tests in `oauth_google_test.go` call `newGoogleMockServer(t)`; `TestGoogleInit_NotConfigured` does not. Some also read `googleMock.server.URL` directly (`:411`) and call `googleMock.setNonce` (`:265,357,457,529,599,683,736,846`).
  - `provider_sign_in_test.go:74-82` calls `newGoogleMockServer`, `newGoogleTestServer(t, db, mock)` and `mock.setNonce`. **PR #409 holds that file**, so the plan does not change it, and keeps every name it uses.
- **`newGoogleTestServer(t, db, googleMock *googleMockServer)`** (`oauth_google_test.go:115-`) uses only `googleMock.server.URL`, for `oidc.NewProvider`.
- **Holds:** check `CAMPAIGN.md` section 3 and `gh pr list --base dev --state open --json number,title,files` for `oauth_google_test.go` first.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs". `codex-collab` takes Codex slots itself; log entry names come from `date -u`; CI must pass every job before the ready line.

## Phase 1 — Google tests on `NewMockGoogle`

**Execution Status:** ✅ SHIPPED at `97c5890d` on 2026-12-14 (PR #430 merged at `d2e21550`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

- [x] **Step 0: selection and before-run.**
  - Names file `runs/api/api-u7-names.txt`: the 12 tests of `oauth_google_test.go`, the 7 tests of `provider_sign_in_test.go` (they share the builder and run unchanged; six of them have three provider subtests each), and the control `TestRoleRecompute_SingleGroup`: 20 top-level names, 38 cases.
  - Before-run on the branch base (label `api-u7-before`): PASS.
- [x] **Step 1:** In `oauth_google_test.go`, rename the body of `newGoogleTestServer` to `newGoogleTestServerAt(t *testing.T, db *testutil.TestDB, issuerURL string) (*Server, *httptest.Server)`, which passes `issuerURL` to `oidc.NewProvider`.
  - `newGoogleTestServer(t, db, googleMock)` becomes `t.Helper(); return newGoogleTestServerAt(t, db, googleMock.server.URL)`.
  - Doc comments on both. The wrapper's comment says it serves the callers that still use the package's own fake.
- [x] **Step 2:** In each of the 11 tests:
  - `googleMock := newGoogleMockServer(t)` → `googleMock := testutil.NewMockGoogle(t)`;
  - `newGoogleTestServer(t, db, googleMock)` → `newGoogleTestServerAt(t, db, googleMock.Server.URL)`;
  - `googleMock.server.URL` → `googleMock.Server.URL`;
  - `googleMock.setNonce(…)` → `googleMock.SetNonce(…)`.

  **Exception:** `TestGoogleCallback_InviteOnlyRejectsNewUser` builds its own server with `RegistrationMode: "invite-only"` (`oauth_google_test.go:392-425`). Keep that inline setup; change only its mock construction, `googleMock.server.URL` and `setNonce`.

  Nothing else changes. The fake (`googleMockServer`, `newGoogleMockServer`) and `newGoogleTestServer` stay: `newGoogleSignIn` in `provider_sign_in_test.go` uses them. Their doc comment says they serve that caller; the follow-up that deletes them is recorded in this plan, not in the comment.
- [x] **Step 3: after-run** (label `api-u7-after`, same names): PASS, `diff-cases` SAME.
- [x] **Step 4: break** (label `api-u7-break-claim`): in `TestGoogleCallback_NewUser`, keep `NewMockGoogle` and change only the nonce the mock puts in its ID token, as `TestGoogleCallback_NonceMismatch` does (`oauth_google_test.go:681-683`): `googleMock.SetNonce("tampered-nonce-value")` instead of the cookie's value.
  - The test must FAIL on its success assertion (`oauth_google_test.go:281-282`), because the callback rejects the wrong nonce claim.
  - Restore the correct `SetNonce(nonceCookie.Value)` (executed with `sed` on the same line; see Deviations).
- [x] **Step 5:** Commit with a log entry. Subject: `test(api): Google OAuth tests use testutil.NewMockGoogle`.

## Phase 2 — Runs, lint, PR

**Execution Status:** ✅ SHIPPED at `b6b6815c` on 2026-12-14 (PR #430 merged at `d2e21550`)

- [x] **Step 1: timing pair**, minutes apart, with the same names: a fresh before on the base and an after on the final tree (labels `api-u7-timing-before` and `api-u7-timing-after`). Report package elapsed, the 11 tests' elapsed and the control's.
  - The structural saving: eleven per-test RSA key generations become one shared generation per binary, saving ten in a run. In the selected tests, 23 generations become 13 (the 6 held Google provider subtests and the 6 generic OIDC provider subtests are unchanged).
  - The pair cannot isolate RSA time: parallel tests overlap, the first users of the shared key wait together for it, and database start and cloning add time. Do not sum parallel tests' elapsed as savings; if the pair is noisy, say inconclusive.
  - Take the base run in Phase 1 Step 0 if it falls within minutes; otherwise use a detached short-path worktree with `web/dist` copied by absolute path.
- [x] **Step 2:** `--count 3 --race` on the names (label `api-u7-race3`).
- [x] **Step 3:** `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [x] **Step 4:** Commit the plan banners with their own log entry, push, and open a PR to `dev` titled `test(api): Google OAuth tests use the shared Google mock`. The body covers:
  - the case set, the timing pair with the control, and the race run;
  - the structural saving (ten RSA generations), reported apart from the timings;
  - that the conversion does not cover distinct signing keys across issuers, a property these tests never exercised;
  - the break;
  - runner status lines and log paths;
  - that `provider_sign_in_test.go`'s caller is left on the fake because #409 holds the file, and that a follow-up deletes the fake and `newGoogleTestServer` once #409 merges;
  - the Astra review.

  Then wait for CI and send the ready line.

Do NOT: change `provider_sign_in_test.go`; change an assertion; change `internal/testutil`.
