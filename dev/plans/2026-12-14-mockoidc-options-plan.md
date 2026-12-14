# `MockOIDC` Options and a Google Preset Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Let `testutil.NewMockOIDC` serve the Google provider's paths and claims, through options and a `NewMockGoogle(t)` preset, so the api package's second OIDC fake (`newGoogleMockServer`, `internal/api/oauth_google_test.go:27-113`, 12 calls: 11 in that file and 1 in `provider_sign_in_test.go:74`) can be replaced by it; and let a test opt into one RSA key per binary instead of a 2048-bit key per mock.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turn 25: all round-1 findings resolved; its one blocker, a helper name colliding with `smtp.go`'s `getJSON`, and three nits applied)
**Overall:** Shipped: PR #418 merged at `28d35a1f` on 2026-12-14T10:58Z with every CI job passing. Branch `claude/test-audit-mockoidc-options` cut from `origin/dev` after PRs #401, #404 and #410 merged. Review round 1 (Astra turn 24): no blocker, six should-fix points and two nits (identity set before the server starts; strict token verification; literal defaults; all seven reserved claims; map ownership; a test that the Google preset shares the key), all applied in this revision; the orchestrator confirmed independent keys by default with `WithSharedKey` opt-in.

The phase ships in one PR; its banner becomes ✅ SHIPPED, with the merge SHA, when the PR merges.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Options and the Google preset | ✅ Shipped | `5249bde1` | PR #418 merged at `28d35a1f`; 6 tests green; 6 break tests red; after-run 83 cases, only additions |

### Deviations
- _None yet._

### Discoveries
- The api session answered (2026-12-14, about 10:35Z): no `internal/api` test, now or planned, needs a token from one mock refused by another provider's verifier; no test signs tokens directly or asserts an issuer or audience mismatch between mocks. So `NewMockGoogle` uses the shared key. Its caution: with a shared key a cross-provider token whose key ID also matched would pass the signature check and be refused only by the issuer and audience checks (the Google and generic mocks have different key IDs, and the go-oidc verifier selects keys by ID first); no test depends on either outcome today. It adopts in its own unit after this merges.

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

Do NOT: change `internal/api` (the api session adopts); change any default of `NewMockOIDC`; make the shared key the default. No current test checks that one provider's token is refused by another's verifier (the matrix builds one provider per subtest, `internal/api/provider_sign_in_test.go:345-371`; the cross-org test reuses one mock, `oauth_oidc_test.go:332-337`), but independent keys keep today's behaviour and keep such a test possible; the orchestrator decided the strict mock stays the default (D8, unit 8).

---

## Phase 1 — Options and the Google preset

**Execution Status:** ✅ SHIPPED at `5249bde1` on 2026-12-14 (PR #418 merged at `28d35a1f`)

### Task 1.1: Options, preset, tests

**Files:**
- Modify: `internal/testutil/mock_oidc.go`
- Create: `internal/testutil/mock_oidc_test.go` (`package testutil`)

Design:

```go
// MockOIDCOption changes one setting of a MockOIDC before its server starts.
type MockOIDCOption func(*mockOIDCConfig)

// mockOIDCConfig is what the options set; NewMockOIDC's defaults are today's.
// The server starts only after every option has run and the config has been
// checked, so the handler reads it without a lock.
type mockOIDCConfig struct {
	authorizationPath string         // default "/authorize"
	keySetPath        string         // default "/keys"
	keyID             string         // default "sso-test-key"
	sub, email        string         // defaults "sso-test-sub-001", "sso-user@example.com"
	clientID          string         // default "test-sso-client"
	claims            map[string]any // extra ID-token claims
	sharedKey         bool
}

func WithAuthorizationPath(path string) MockOIDCOption
func WithKeySetPath(path string) MockOIDCOption
func WithKeyID(id string) MockOIDCOption
// WithClaims adds claims to every ID token. The map is copied at the top level,
// so later changes to it do not reach the mock; claim values must not be
// changed after the call (a nested slice or map is shared). Several WithClaims
// merge, a later value for a key replacing an earlier one. A key the mock sets
// itself (iss, sub, email, aud, exp, iat, nonce) fails NewMockOIDC.
func WithClaims(claims map[string]any) MockOIDCOption
// WithSharedKey signs with one 2048-bit key generated once per test binary and
// shared by every mock that asks for it. The key ID, server, nonce and claims
// stay per mock.
func WithSharedKey() MockOIDCOption

func NewMockOIDC(t *testing.T, opts ...MockOIDCOption) *MockOIDC

// newMockOIDCConfig applies opts to the defaults and checks the result; it is
// what NewMockOIDC uses, and returns an error instead of failing a test.
func newMockOIDCConfig(opts ...MockOIDCOption) (mockOIDCConfig, error)

// NewMockGoogle is a MockOIDC with the values of Google's provider the api
// tests depend on: /auth and /jwks, key ID test-key-1, subject google-sub-12345,
// email guser@example.com with email_verified true, client
// test-google-client-id, and the shared key.
func NewMockGoogle(t *testing.T) *MockOIDC
```

- **Identity before the server starts.** The subject, email and client ID are config fields, set by unexported options that `NewMockGoogle` passes (`withIdentity(sub, email, clientID)`, not exported: the exported `Sub`, `Email` and `ClientID` fields stay as they are for existing callers). `NewMockOIDC` copies the checked config into the `MockOIDC` (its exported fields included) before `httptest.NewServer`, so every input the handler reads, other than the mutex-protected nonce, is set before the server starts (`mock.Server` is assigned after `httptest.NewServer` returns, which is safe: the handler takes its URL from `r.Host`, not from `mock.Server`). The existing exported fields are still read by the handler, as today; a caller that changes them after creation keeps today's behaviour (`oauth_oidc_test.go`, unchanged).
- **The shared key**: a package-level `sync.Once` with a cached key and error; the error fails each caller with `t.Fatalf`, outside the Once. Only the key is shared.
- **Reserved claims** are rejected in `newMockOIDCConfig`, which `NewMockOIDC` turns into `t.Fatalf` naming the key.
- **The `/token` handler** builds the standard claims, then adds the copied extra claims (no overlap, by the check).
- **`NewMockGoogle` uses `WithSharedKey`**: the api session confirmed (2026-12-14, Discoveries) that no test relies on a Google mock's key differing from another mock's. The access token stays `mock_access_token` (the fake's `goog_test_access_token` is asserted nowhere, and the callback consumes only the ID token, `internal/api/oauth_google.go:63-78`); no `name` claim (production falls back to the email, `oauth_google.go:128-132`).

Steps:

1. Baseline: every `internal/testutil` test except `TestRyuk_ReapsOrphanedContainers`, label `infra-u8-before`.
2. Tests (red: BUILD_FAIL, then green), each `t.Parallel()`, in `mock_oidc_test.go` (`package testutil`).
   Helpers: `mustGetOIDCJSON(t, url, into)`, which calls the package's existing `getJSON` (`smtp.go`: requires 200, 5 s per request) and fails the test on its error; `getStatus(t, url) int` for paths expected to 404; and `verifyIDToken(t *testing.T, token, keySetURL string) (jwt.MapClaims, error)`, which fetches the key set, requires exactly one key whose `kid` equals the token header's (non-empty) `kid` with `kty` RSA, `use` sig and `alg` RS256, decodes `n` and `e` into an `*rsa.PublicKey`, and parses with `jwt.WithValidMethods([]string{"RS256"})`. It returns the parse error to the caller and does not check the issuer: the cross-key test needs a signature failure, and two mocks have different issuers by design.
   - `TestNewMockOIDC_DefaultsUnchanged`: discovery `issuer` equals the server URL, `authorization_endpoint` is `/authorize`, `token_endpoint` `/token`, `jwks_uri` `/keys`; the key set has key ID `sso-test-key`; the `/token` response has `access_token` `mock_access_token`, `token_type` `bearer`, `expires_in` 3600; its ID token verifies, and its claims are exactly the seven standard names, with `iss` the server URL, `sub` `sso-test-sub-001`, `email` `sso-user@example.com`, audience (through `GetAudience()`) exactly `[test-sso-client]`, `exp` after `iat`, and `nonce` the value set with `SetNonce`. The literal values are written in the test, not read from the mock.
   - `TestNewMockOIDC_OptionsChangePathsKeyIDAndClaims`: with `WithAuthorizationPath("/auth")`, `WithKeySetPath("/jwks")`, `WithKeyID("k2")`, `WithClaims({"email_verified": true})`: discovery names `/auth` and `/jwks`; `getStatus` of `/keys` is 404; `/jwks` serves key `k2`; the token header's `kid` is `k2`, the token verifies, and it carries `email_verified: true`.
   - `TestWithClaims_CopiesTheMapAndMerges`: change the caller's map after `NewMockOIDC`; the next token is unchanged. Two `WithClaims` calls merge, the later value winning for a shared key.
   - `TestNewMockOIDCConfig_RejectsReservedClaims`: a table of the seven reserved names, each passed through `newMockOIDCConfig(WithClaims({name: "x"}))`, returns an error naming it; `email_verified` is accepted.
   - `TestNewMockOIDC_KeysIndependentUnlessShared` (the test the orchestrator asked for, pinning the strict default): two default mocks serve different moduli, and a token from each fails `verifyIDToken` against the other's key set with a signature error (`errors.Is(err, jwt.ErrTokenSignatureInvalid)`); two `WithSharedKey` mocks serve the same modulus, and a token from each verifies against the other's key set when their key IDs are made equal for the check (the helper matches `kid`, so the test gives both shared mocks the same `WithKeyID`).
   - `TestNewMockGoogle_ServesGoogleValues`: discovery `/auth`, `/token`, `/jwks`; key `test-key-1`; the token verifies and has `sub` `google-sub-12345`, `email` `guser@example.com`, `email_verified` true, audience exactly `[test-google-client-id]`, and the nonce; and its served modulus equals that of a generic `WithSharedKey` mock (so the preset really uses the shared key), whose key ID differs.
3. Implement; run the six tests (green). The 14 existing `NewMockOIDC` callers are in `internal/api`, another session's package, so they are not run here; the PR's "Test: API" CI job runs them, and `TestNewMockOIDC_DefaultsUnchanged` pins their defaults.
4. Commit `test(testutil): MockOIDC options and a Google preset`, with its log entry.
5. Break tests (after the commit; clean tree before and after; restore with `git checkout -- internal/testutil/mock_oidc.go`):
   1. `WithSharedKey` ignored (each mock generates its own key): the shared-key assertions fail.
   2. The default uses the shared key: the independence and cross-rejection assertions fail.
   3. No copy of the claims map anywhere (remove the effective copy, wherever it is): the copy test fails. The test mutates a key that no later option sets, so merging cannot mask the mutation.
   4. `WithKeySetPath` ignored in the handler (still serving `/keys`): `getStatus` of `/keys` is 200, and the options test fails.
   5. `NewMockGoogle` omits `email_verified`: its test fails.
   6. `newMockOIDCConfig` no longer rejects `nonce`: the reserved-claims table fails on that row.
6. After-run (baseline list plus the six), `diff-cases` (only additions), lint, plan status commit before the CI wait, PR titled `test(testutil): MockOIDC options and a Google preset`. Body: runs, case diff, breaks, what `NewMockGoogle` reproduces and what it does not, the api session's answer on the shared key, the mechanical adoption for its 12 callers (11 in `oauth_google_test.go`, 1 in `provider_sign_in_test.go:74`; `.server.URL` to `.Server.URL`, `.setNonce` to `.SetNonce`, the fixture parameter type to `*testutil.MockOIDC`), Astra rounds, "Full suite: not run". Then CI green on the final head and the orchestrator's ready line.
