# Test audit: the identity mocks share a key — plan

**Goal:** Every identity-provider mock in `internal/api` tests signs with the one RSA key that `testutil` generates once per test binary.
- The package's own Google fake (`googleMockServer`, which generates a 2048-bit RSA key per call) is deleted, and its last caller moves to `testutil.NewMockGoogle`.
- The generic `testutil.NewMockOIDC(t)` calls, each of which generates its own key, pass `testutil.WithSharedKey()`.

Every test keeps its name and its assertions.

**Architecture:** Test-only, in `internal/api`. No `internal/testutil` change: `NewMockGoogle` and `WithSharedKey` exist since PR #418, and both draw on the same `sync.Once` key (`internal/testutil/mock_oidc.go:178-191`). One PR, two phases.

**Tech Stack:** Go 1.27 `testing`, `testutil.NewMockOIDC`, `testutil.NewMockGoogle`, the campaign runner `test-targeted`, and the toolsmith tool `go-tests-reaching` for the selection.

**Source:** the remainder of API-U7 (`dev/plans/2026-12-14-test-audit-api-u7-mock-google-plan.md`, Discoveries: the Google fake stayed for `provider_sign_in_test.go`, which PR #409 held). The orchestrator assigned the generic OIDC shared keys on 2026-12-14, after PR #434, to this same PR, with two conditions:
1. a test that depends on two mocks having different keys keeps independent keys, and the plan names each such test;
2. the saving is stated as key generations, and a timing pair is reported but not relied on, as in #430.

PR #409 merged at `b4610e38`, which released these files.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, `gpt-6.3-astra`, cross-model, turn 29): "correct the execution counts and structural saving before execution … the remaining wording and evidence refinements need no further review round". All applied. The orchestrator's conditions, added afterwards (the `iss` and issuer URL breaks), go to the PR review.
**Overall:** 2/2 phases shipped. PR #484 (https://github.com/scarson/CVErt-Ops/pull/484) merged at `5fed0ddb` on 2026-12-14, after CI passed every job on head `ba376067`. Work commit `5e46942d`; the `iss` tests were added on the orchestrator's decision (Deviations).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — The Google fake goes | ✅ Shipped | `5e46942d` | Google nonce break red (only `google`, `nonce mismatch`); PR #484 merged at `5fed0ddb` |
| 2 — Generic OIDC mocks on the shared key, runs, PR | ✅ Shipped | `5e46942d` | 22 calls shared; +2 `iss` tests; 88 cases, +6 added, 0 removed; breaks red; race 264/264; lint 0; PR #484 merged at `5fed0ddb` |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11).
- **Added task, the `iss` tests (orchestrator, option (a), after Step 3b found the gap).**
  - `TestOIDCCallback_TokenFromAnotherIssuerIsRefused` (`sso_issuer_test.go`) and `TestGoogleCallback_TokenFromAnotherIssuerIsRefused` (`oauth_google_test.go`). Each has a control that signs in with the right issuer, and a refused case asserting 400, no auth cookie, and the verify record naming the issuer mismatch.
  - Their breaks: `SkipIssuerCheck` in each verifier turns only that test red (`api-idmock-break-iss-oidc-2`, `-google-2`); another issuer's token then signs in with 302 and session cookies.
  - The orchestrator's condition 1 (wording per Astra turn 31). At `c506a1a1`, before the remaining independent mocks were converted, the 82 selected cases passed with both issuer checks disabled (`api-idmock-base-break-iss`). The base's 11 `NewMockGoogle` calls already shared a key. The earlier shared-key run on this branch passed with only the OIDC issuer check disabled (`api-idmock-break-iss`). The new tests detect each missing check independently.
  - Supporting helpers: `newOIDCTestServer` takes further mocks whose ports it lists, and `runOIDCCallback` is built on `runOIDCCallbackAnswer`, which returns status and headers.
- Phase 1 Step 3 and Phase 2 Step 3a: the reruns `-2` are the valid ones. The first Google break tampered both fixtures' identical `setNonce` lines; the first OIDC break did not build, lacking the `io` import.
- Phase 2 Step 2 and Step 4: the final after-run is `api-idmock-after-3`, on 45 names (the frozen 43 plus the two `iss` tests), with 6 cases added and the rest SAME.
  - **The timing pair** is the matched 82-case pair (Astra turn 31): `api-idmock-before` and `api-idmock-after`, started 5 min 43 s apart, show package 8.81 s → 8.86 s and control 0.26 s → 0.97 s. That is essentially unchanged, and the claim stays structural. `api-idmock-after-3` (88 cases, 7.77 s) is a final-tree observation on a different selection.
  - **Four more builder callers** reach the changed `newOIDCTestServer` or `runOIDCCallback` through the unchanged nil-mock branch: `TestIdentityLinking_NoSSOConnection`, `TestOIDCLogin_InvalidConnectionID`, `TestOIDCLogin_NonexistentConnectionID` and `TestOIDCStart_UnlistedPrivateIssuerIsNotFetched` (Astra turn 31). They were run on the base (`api-idmock-builder-before`, a detached worktree since removed) and on the branch (`api-idmock-builder-after`): 4 cases each, SAME.
  - Phase 2 Step 3c: the recorded failure concerns the HTTPS loopback literal (`"https://127.0.0.1": got 201, want 422`), not the mock's HTTP URL, which the scheme check refuses separately.

### Discoveries
- **No test covers the ID token's `iss` check** (Phase 2 Step 3b, run `api-idmock-break-iss`, 2026-12-14 21:10 UTC).
  - With `SkipIssuerCheck: true` in the verifier at `oauth_oidc.go:242`, all 82 cases of the selection pass. `oauth_google.go:81` builds its verifier the same way and is equally uncovered.
  - With one shared key, a token mock A signs verifies against mock B's key set, so the `iss` check is the only thing that separates them.
  - Reported to the orchestrator. The proposed test: two shared-key mocks, an SSO connection on B, and `B.SetTokenEndpoint` pointing at A's `/token`. The callback must refuse A's token.
  - **Resolved in this PR** by the two `iss` tests (Deviations). The gap predates the shared key: the base run with independent keys passes with the checks skipped.

## Context the executor needs

Line numbers are from `origin/dev` at `07292c55`; re-read each before editing.

- **The Google fake** (`oauth_google_test.go`):
  - `googleMockServer` (`:27-48`) and `newGoogleMockServer` (`:50-112`), which generates an RSA key per call;
  - the wrapper `newGoogleTestServer(t, db, googleMock)` (`:114-121`), which calls `newGoogleTestServerAt(t, db, googleMock.server.URL)`;
  - the fake's imports: `crypto/rand`, `crypto/rsa`, `encoding/base64`, `encoding/json` (its uses at `:10,62,75,100` are all in the fake), `math/big`, `sync`, `github.com/golang-jwt/jwt/v5`. Some may also be used elsewhere in the file; let `goimports` and `go vet` decide.
- **Its last caller:** `newGoogleSignIn` (`provider_sign_in_test.go:75-92`) builds `newGoogleMockServer(t)` and `newGoogleTestServer(t, db, mock)`, and reads `mock.setNonce` and `mock.server.URL + "/auth"`.
  - `testutil.NewMockGoogle(t)` (`internal/testutil/mock_oidc.go:278-288`) matches the fake in what it advertises and serves:
    - it advertises the authorization path `/auth`. Neither mock serves an authorization page there, and the fixture only checks the redirect target;
    - the key set `/jwks`, key ID, identity (`google-sub-12345`, `guser@example.com`, audience `test-google-client-id`), `email_verified` and the signing algorithm;
    - it exposes `Server` and `SetNonce`;
    - its access-token literal differs, which nothing reads: the Google callback consumes the ID token (`oauth_google.go:65-112`).
  - `providerSignInFixtures` (`:49-56`) is looped over by six tests in `provider_sign_in_test.go` (`:382,400,423,449,540,560`). It is also looped over in `browser_session_test.go`: 3 runs at `:688-696`, 2 at `:725-729`, and 1 each at `:809-812` and `:834-837`. So `newGoogleSignIn` and `newOIDCSignIn` each run **13** times per run (Astra turn 29, corroborated by 13 Google and 13 OIDC subtests in `runs/wave-5/20261214T203645Z-wave5-internal-api.jsonl`).
- **The generic OIDC calls**, `testutil.NewMockOIDC(t)` with no option. Each is a top-level statement of its test (one execution per run), except `provider_sign_in_test.go:100`, which `newOIDCSignIn` runs 13 times:

  | File | Calls | Note |
  |---|---|---|
  | `oauth_oidc_test.go` | 12 (`:129,230,292,320,346,458,538,619,657,726,759,837`) | in the orchestrator's 14 |
  | `disabled_account_test.go` | 1 (`:412`) | in the 14 |
  | `provider_sign_in_test.go` | 1 (`:100`, 13 executions) | in the 14 |
  | `sso_issuer_test.go` | 7 (`:149,173,189,212,306,334,411`) | added by #409 after the 14 were counted |
  | `browser_session_test.go` | 1 (`:775`) | added by #409 |

- **Tests that depend on two mocks having different keys: none found.**
  - No test in these five files builds two mocks and checks that one mock's token is refused by the other.
  - None signs or tampers a token itself: `grep -niE 'rsa\.|SignedString|PrivateKey|SigningKey|signature|forged'` finds nothing in them.
  - The one test that touches keys, `TestOIDCCallback_KeysOnUnlistedPortAreRefused` (`sso_issuer_test.go:330-350`), repoints the key-set URI to an unlisted port. It depends on that fetch being refused, not on which key signs.
  - Every call therefore gets `WithSharedKey()`. If execution finds a test that does depend on distinct keys, that test keeps its own key and is named in Deviations.
- **What sharing gives up:** sharing removes the cryptographic distinction between mock issuers. With one key, a token one mock signs would also verify against another mock's key set. Full acceptance still needs the issuer (`iss`), audience and key-ID checks.
  - No test here exercises that distinction, but it is no longer exercised by accident either.
  - Within a same-kind pair of mocks (two generic, or two Google), the ID token's `iss` check is the distinguishing validation. Generic and Google mocks also differ in key ID and audience. Phase 2 Step 3b breaks the check. The PR body says all this.
- **The issuer checks** (the orchestrator's condition for `sso_issuer_test.go`, a security boundary from PR #409):
  - The issuer URL check: `sso.go:120-145` refuses non-https, relative, credential-bearing and private issuer URLs, and `sso_issuer_test.go` tests it at create and patch.
  - The ID token's `iss` check: go-oidc's verifier does it by default; `oauth_oidc.go:242` builds it with `oidc.Config{ClientID: conn.ClientID}`, without `SkipIssuerCheck`.
  - Phase 2 Step 3 breaks both, after every mock shares the key.
- **Structural saving:** identity-provider mock RSA 2048 key generations in one ordinary run of `internal/api` (Astra turn 29). The shared key is generated once per test binary (`sync.Once`), so it also survives repeated tests within one binary.
  - Before: 13 from the Google fake, 34 from the generic calls (21 top-level and 13 from `newOIDCSignIn`), and 1 shared, from `NewMockGoogle`: **48**.
  - After, with all 22 calls: **1**, saving 47.
  - With only the 14 assigned calls, the 8 added by #409 stay independent: 48 → 9, saving 39.
  - Other RSA generation in the package is unchanged, for example the simulated browser keys at `dbsc_testhelpers_test.go:123-134`.
- **Holds:** check `gh pr list --base dev --state open --json number,title,files` for the five files and `oauth_google_test.go` first. None was held at 2026-12-14 20:55 UTC. #462 and #470 hold other files.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs".
  - `codex-collab` takes Codex slots itself.
  - Log entry names come from `date -u`.
  - CI must pass every job before the ready line.

## Phase 1 — The Google fake goes

**Execution Status:** ✅ SHIPPED at `5e46942d` on 2026-12-14 (PR #484 merged at `5fed0ddb`; claimed 2026-12-14T21:02Z, branch `claude/test-audit-api-identity-mocks`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

- [x] **Step 0: selection and before-run** (shared with Phase 2).
  - `go-tests-reaching --dir <worktree>/internal/api --func NewMockOIDC --func NewMockGoogle --func newGoogleMockServer --func newGoogleTestServer --func newGoogleTestServerAt --add TestRoleRecompute_SingleGroup --out <runs/api>/api-idmock-names.txt`. Record the count. Expected, per Astra turn 29: 43 names, 42 reaching the mocks and 1 control.
  - Freeze the file and reuse it for every run.
  - Before-run on the branch base, label `api-idmock-before`: PASS. Expected: 82 cases, 43 top-level plus 13 runs of each of three providers.
- [x] **Step 1:** In `newGoogleSignIn`:
  - `mock := testutil.NewMockGoogle(t)`;
  - `srv, ts := newGoogleTestServerAt(t, db, mock.Server.URL)`;
  - `setNonce: mock.SetNonce`;
  - `authorizeURL: mock.Server.URL + "/auth"`.
- [x] **Step 2:** Delete `googleMockServer`, `newGoogleMockServer` and the `newGoogleTestServer` wrapper from `oauth_google_test.go`, with their doc comments. Remove imports that become unused. Update the file's ABOUTME if it mentions the fake. `go vet ./internal/api/` must be clean.
- [x] **Step 3: green, then break.** First run `TestProviderSignIn_NoStepsIssuesFullSession` on the converted fixture (label `api-idmock-google-green`): PASS.
  - Break (label `api-idmock-break-google`): in `newGoogleSignIn`, temporarily set `setNonce: func(string) { mock.SetNonce("tampered-nonce-value") }`, and run the same test.
  - Expected: its `google` subtest FAILS with `callback: status = 400, want 302`, and the `github` and `oidc` subtests pass. Quote the line.
  - Other callback failures also answer 400, so for this run only, temporarily capture the callback's response body and confirm it says `nonce mismatch` (`oauth_google.go:105-113`).
  - Restore both temporary edits with the Edit tool and check with `git diff`.

## Phase 2 — Generic OIDC mocks on the shared key, runs, PR

**Execution Status:** ✅ SHIPPED at `5e46942d` on 2026-12-14 (PR #484 merged at `5fed0ddb`; CI passed every job on head `ba376067`)

- [x] **Step 1:** Each of the 22 `testutil.NewMockOIDC(t)` calls in the table above becomes `testutil.NewMockOIDC(t, testutil.WithSharedKey())`. The orchestrator decided on all 22 (2026-12-14). Nothing else changes.
- [x] **Step 2: after-run** (label `api-idmock-after`, same names): PASS, 82 cases, `diff-cases` SAME by name.
- [x] **Step 3: breaks**, each restored with the Edit tool and checked with `git diff`. Production files are never committed.
  - **3a, nonce** (label `api-idmock-break-oidc`): in `TestOIDCFlow_Success`, replace the nonce setter at `oauth_oidc_test.go:188` with `mock.SetNonce("tampered-nonce-value")`.
    - Expected: FAIL with `callback: got 400, want 302`.
    - For this run only, temporarily capture the response body and confirm `nonce mismatch` (`oauth_oidc.go:262-270`).
  - **3b, the ID token's `iss` check** (label `api-idmock-break-iss`): temporarily build the verifier at `oauth_oidc.go:242` with `SkipIssuerCheck: true`. Run the whole selection.
    - If a test turns red, quote it.
    - If none does, no test covers the `iss` check. With a shared key, that check is the only thing separating two mocks' tokens. Record it in Discoveries, stop, and ask the orchestrator before adding a test. The likely test: two shared-key mocks; a token from mock A presented at mock B's connection must be refused.
  - **3c, the issuer URL check** (label `api-idmock-break-issuerurl`): temporarily remove the internal-host refusal in `validateIssuerURL` (`sso.go:146-147`, `if !listed && isInternalHost(host) { return … }`). Run the `sso_issuer_test.go` tests.
    - Expected: `TestCreateSSO_RefusesLoopbackIssuerWhenNotListed` turns red, because it now accepts the loopback URL of a shared-key mock. Quote it, and any other test that turns red.
- [x] **Step 4: timing pair**, minutes apart, with the same names: `api-idmock-before` and `api-idmock-after` if they are within minutes, otherwise a fresh pair.
  - Report the package elapsed, the converted tests' elapsed ranges and the control's.
  - The claim is structural: 48 → 1 identity-provider mock key generations. The timings are reported as an observation only:
    - parallel tests overlap;
    - database start and cloning add time;
    - the Docker VM's clock runs 1-5% fast since 2026-12-14 20:15 UTC, per the orchestrator.
- [x] **Step 5:** `--count 3 --race` on the names (label `api-idmock-race3`). Then `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [x] **Step 6:** Commit the work with a log entry, then this plan's banners with their own entry.
  - Push, and open a PR to `dev` titled `test(api): identity mocks share one signing key`.
  - The body covers:
    - the selection and case set;
    - the structural saving, with the timing pair and the control;
    - the breaks (nonce for Google and OIDC, the `iss` check, the issuer URL check);
    - the race run and lint;
    - that no test depends on distinct keys, with the evidence above, and what sharing gives up;
    - the Astra review.
  - Then watch CI in the background and send the ready line.

Do NOT: change `internal/testutil`; change an assertion; add `WithSharedKey` to a call that already passes options; touch any other file.

## Decisions

- **Scope: all 22 calls** (orchestrator, 2026-12-14).
  - The orchestrator first assigned "the 14 generic OIDC mock calls", counted before #409 merged. #409 added 8 more of the same kind: 7 in `sso_issuer_test.go` and 1 in `browser_session_test.go`.
  - With all 22, these mocks generate no independent identity-provider signing key.
  - The orchestrator's conditions:
    - the issuer-check break for `sso_issuer_test.go` (Phase 2 Step 3c, plus 3b for the token's `iss`);
    - keep the statement of what sharing gives up;
    - a timing pair with a control, reported as an observation;
    - the case set SAME by name.
