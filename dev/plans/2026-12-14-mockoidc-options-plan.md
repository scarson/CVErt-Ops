# `MockOIDC` Options and a Google Preset Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Let `testutil.NewMockOIDC` serve the Google provider's paths and claims, through options and a `NewMockGoogle(t)` preset, so the api package's second OIDC fake (`newGoogleMockServer`, `internal/api/oauth_google_test.go:27-113`, 13 calls) can be replaced by it; and let a test opt into one RSA key per binary instead of a 2048-bit key per mock.

**Architecture:** `NewMockOIDC(t, opts ...MockOIDCOption)` keeps today's defaults (paths `/authorize` and `/keys`, key ID `sso-test-key`, its own key), so the 14 existing calls are unchanged. Options change the authorization path, the key-set path, the key ID, add ID-token claims, or select a key shared by every mock in the binary that also asks for it. `NewMockGoogle(t)` is `NewMockOIDC` with Google's values. The callers in `internal/api` move in the api session's own PR.

**Tech Stack:** Go 1.27, `github.com/golang-jwt/jwt/v5` (already used by `mock_oidc.go`), `net/http/httptest`, the campaign runner `test-targeted`.

**Campaign context:** test-suite audit of 2026-12-14, area `infra`, D8 unit 8, finding INFRA-11 and the api session's request. Design: `dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` section 7, row "`MockOIDC` options for Google" (authoritative), reduced here to the options the Google fake needs (YAGNI: no subject, email, audience or token-response options, because `MockOIDC`'s exported `Sub`, `Email` and `ClientID` fields already serve them).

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

**Plan review:** ⬜ NOT RUN
**Overall:** Not started. Branch `claude/test-audit-mockoidc-options` cut from `origin/dev` after PRs #401, #404 and #410 merged.

The phase ships in one PR; its banner becomes ✅ SHIPPED, with the merge SHA, when the PR merges.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Options and the Google preset | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- _None yet._

---

## Rules

```
BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (section 16)
Follow TDD: write failing test → implement → verify green.
```

```
BEFORE marking this task complete:
1. Review the tests against dev/testing-pitfalls.md
2. Run the tests and confirm green
If an assertion races or flakes, fix it with deterministic synchronization,
never by weakening it; if that fails, STOP and raise it to the orchestrator.
```

Campaign rules (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, binding): tests only through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg ./internal/testutil --run <Name>... --label infra-u8-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra` (never `--db no`, never `--whole-package`); change only `internal/testutil` and this unit's docs; one implementation-log entry per commit; one plain git command per Bash call; `golangci-lint run --allow-parallel-runners ./internal/testutil/...` before the PR; every CI job passing on the final head (D9).

Do NOT: change `internal/api` (the api session adopts); change any default of `NewMockOIDC`; make the shared key the default (a shared default would let a verifier accept another provider's token unnoticed in the provider-matrix tests, `internal/api/provider_sign_in_test.go:46-53`).

---

## Phase 1 — Options and the Google preset

**Execution Status:** ⬜ NOT STARTED

### Task 1.1: Options, preset, tests

**Files:**
- Modify: `internal/testutil/mock_oidc.go`
- Create: `internal/testutil/mock_oidc_test.go` (`package testutil`)

Design:

```go
// MockOIDCOption changes one setting of a MockOIDC before it starts.
type MockOIDCOption func(*mockOIDCConfig)

// mockOIDCConfig is what the options set; NewMockOIDC's defaults are today's.
type mockOIDCConfig struct {
	authorizationPath string         // default "/authorize"
	keySetPath        string         // default "/keys"
	keyID             string         // default "sso-test-key"
	claims            map[string]any // extra ID-token claims, copied
	sharedKey         bool
}

func WithAuthorizationPath(path string) MockOIDCOption
func WithKeySetPath(path string) MockOIDCOption
func WithKeyID(id string) MockOIDCOption
// WithClaims adds claims to every ID token. The map is copied. A key the mock
// sets itself (iss, sub, email, aud, exp, iat, nonce) fails the test.
func WithClaims(claims map[string]any) MockOIDCOption
// WithSharedKey signs with one 2048-bit key generated once per test binary and
// shared by every mock that asks for it.
func WithSharedKey() MockOIDCOption

func NewMockOIDC(t *testing.T, opts ...MockOIDCOption) *MockOIDC

// NewMockGoogle is a MockOIDC with the values of Google's provider the api
// tests depend on: /auth and /jwks, key ID test-key-1, subject google-sub-12345,
// email guser@example.com verified, client test-google-client-id, shared key.
func NewMockGoogle(t *testing.T) *MockOIDC
```

- The shared key: a package-level `sync.Once` with a cached key and error (the error fails each caller with `t.Fatalf`, outside the Once).
- Reserved claim keys are checked in `NewMockOIDC` after the options run, so `WithClaims` itself needs no `t`; `t.Fatalf` names the key.
- The `/token` handler builds the standard claims, then adds the copied extra claims (no overlap, by the check above).
- `NewMockGoogle` uses `WithSharedKey` only if Step 1 finds no api test that relies on the Google mock's key differing from another mock's; otherwise it keeps its own key, and that is recorded in Deviations. The Google fake's access token value (`goog_test_access_token`) is not asserted anywhere (check with `grep -rn goog_test_access_token internal/`); `NewMockGoogle` keeps `MockOIDC`'s `mock_access_token`.

Steps:

1. Baseline: every `internal/testutil` test except `TestRyuk_ReapsOrphanedContainers`, label `infra-u8-before`. Read every `newGoogleMockServer` caller (`grep -rn newGoogleMockServer internal/api`) and the provider-matrix tests, and record in Discoveries any Google-fake behaviour `NewMockGoogle` does not reproduce, and whether any test needs the Google key to differ from another mock's.
2. Tests (red: BUILD_FAIL, then green), each `t.Parallel()`. A helper `fetchJSON(t, url, into)` and a helper that fetches the key set and verifies a token's RS256 signature with it (`jwt.Parse` with the key-set's `n`/`e` and the token header's `kid`).
   - `TestNewMockOIDC_DefaultsUnchanged`: discovery gives `/authorize`, `/keys`; the key set has key ID `sso-test-key`; a `/token` response's ID token verifies against `/keys`, carries `sub`, `email`, `aud` (`test-sso-client`) and the nonce set with `SetNonce`, and no extra claim.
   - `TestNewMockOIDC_OptionsChangePathsKeyIDAndClaims`: with `WithAuthorizationPath("/auth")`, `WithKeySetPath("/jwks")`, `WithKeyID("k2")`, `WithClaims({"email_verified": true})`: discovery names `/auth` and `/jwks`; `/keys` is 404 and `/jwks` serves key `k2`; the token's header `kid` is `k2`, it verifies, and it carries `email_verified: true`.
   - `TestWithClaims_CopiesTheMap`: change the caller's map after `NewMockOIDC`; the next token is unchanged.
   - `TestMockOIDCConfig_RejectsReservedClaim`: the config check function returns an error naming `sub` for `WithClaims({"sub": "x"})` (the check is a function returning an error, which `NewMockOIDC` turns into `t.Fatalf`, so it is testable without a failing `t`).
   - `TestNewMockOIDC_KeysIndependentUnlessShared`: two default mocks serve different key moduli; two `WithSharedKey` mocks serve the same one; a token from one shared mock verifies against the other's key set, and a default mock's token does not verify against a shared mock's.
   - `TestNewMockGoogle_ServesGoogleValues`: discovery `/auth` and `/jwks`, key `test-key-1`; the token verifies and has `sub` `google-sub-12345`, `email` `guser@example.com`, `email_verified` true, `aud` `test-google-client-id`, and the nonce.
3. Implement; run the six tests (green). The 14 existing `NewMockOIDC` callers are in `internal/api`, another session's package, so they are not run here; the PR's "Test: API" CI job runs them, and their unchanged defaults are pinned by `TestNewMockOIDC_DefaultsUnchanged`.
4. Commit `test(testutil): MockOIDC options and a Google preset`, with its log entry.
5. Break tests (after the commit; clean tree before and after; restore with `git checkout -- internal/testutil/mock_oidc.go`):
   1. `WithSharedKey` ignored (each mock generates its own key): the shared-key assertions fail.
   2. The default uses the shared key: the independence assertion fails.
   3. `WithClaims` stores the caller's map without copying: the copy test fails.
   4. `WithKeySetPath` ignored in the handler (still serving `/keys`): the options test fails.
   5. `NewMockGoogle` omits `email_verified`: its test fails.
6. After-run (baseline list plus the six), `diff-cases` (only additions), lint, plan status commit before the CI wait, PR titled `test(testutil): MockOIDC options and a Google preset` (body: runs, case diff, breaks, what `NewMockGoogle` reproduces and what it does not, the 13 callers it is meant to replace, Astra rounds, "Full suite: not run"), CI green on the final head, the orchestrator's ready line.
