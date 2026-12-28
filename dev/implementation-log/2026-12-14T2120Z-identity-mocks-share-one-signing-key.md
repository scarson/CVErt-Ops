# Identity mocks share one signing key

Plan: `dev/plans/2026-12-14-test-audit-api-identity-mocks-shared-key-plan.md` (Astra plan review turn 29), on `origin/dev` `c506a1a1`.

## What was built

| Item | Description |
|---|---|
| `oauth_google_test.go` | Deleted the package's own Google fake (`googleMockServer`, `newGoogleMockServer`, which generated an RSA key per call) and the `newGoogleTestServer` wrapper, with their imports. The ABOUTME names `testutil.NewMockGoogle`. |
| `provider_sign_in_test.go` | `newGoogleSignIn` uses `testutil.NewMockGoogle` and `newGoogleTestServerAt`. |
| 22 `testutil.NewMockOIDC(t)` calls | Pass `testutil.WithSharedKey()`: `oauth_oidc_test.go` (12), `disabled_account_test.go` (1), `provider_sign_in_test.go` (1), `sso_issuer_test.go` (7), `browser_session_test.go` (1). |
| `TestOIDCCallback_TokenFromAnotherIssuerIsRefused` (new, `sso_issuer_test.go`) | Two shared-key mocks and an SSO connection on the first; the server lists both mocks' ports. `own_issuer_signs_in`: the connection's own provider issues the token, and the callback answers 302 with an access cookie and no `oidc` log record. `token_from_other_issuer_is_refused`: the connection's discovery names the other mock's token endpoint, and the callback must answer 400 with no auth cookie and one ERROR `oidc callback: verify id token` naming `id token issued by a different provider, expected <issuer> got <other>`. |
| `TestGoogleCallback_TokenFromAnotherIssuerIsRefused` (new, `oauth_google_test.go`) | The same two cases for the Google callback, with two `NewMockGoogle` mocks and the record `google oidc: verify id token`. |
| Helpers | `newOIDCTestServer` takes further mocks whose ports it also lists; existing callers are unchanged. `runOIDCCallback` is built on `runOIDCCallbackAnswer`, which returns the callback's status and headers. |

## Key decisions

- **The `iss` tests** were added on the orchestrator's decision (option (a)). The plan's break 3b found that no test covered the ID token's `iss` check. With one shared key, that check is the only thing that refuses another mock's token.
- **The gap is old.** On the base `c506a1a1`, with independent keys and both verifiers' `iss` checks skipped (`api-idmock-base-break-iss`, in a detached worktree since removed), all 82 cases passed. No test has ever sent another issuer's token. With independent keys, the signature check would also have refused one.
- **Distinct keys:** no test needs them (plan, Context). Each new test's control shows the two-mock setup signs in when the issuer is right. The refused case fails at verification, after the code exchange through the allowlisted port and before the nonce check, with the issuer-mismatch error.
- **No production or mock change.** `NewMockGoogle` returns a `*MockOIDC`, so `SetTokenEndpoint` serves the Google test as well.
- The helpers return status and headers instead of a `*http.Response` whose body they had already closed, which `bodyclose` cannot see.

## Quality checks

- **Selection:** `go-tests-reaching` gave 43 names (42 reaching the mocks, 1 control), and 82 cases, as Astra predicted. The two new tests were added afterwards: 45 names (`api-idmock-names-final.txt`).
- **Before** (`api-idmock-before`, `c506a1a1`): `STATUS: PASS`, `CASES: 82`. **After** (`api-idmock-after-3`): `STATUS: PASS`, `CASES: 88 (pass 88, fail 0, skip 0)`. `diff-cases`: 0 removed, 6 added (the two new tests and their two subtests each), 0 status changes. After Phase 2 Step 1 alone (`api-idmock-after`): 82 cases, SAME.
- **Breaks**, each restored; production files were edited only temporarily:

  | Label | Temporary change | Result |
  |---|---|---|
  | `api-idmock-break-google-2` | Google fixture's nonce tampered | only `google` fails: `callback: status = 400, want 302 … body nonce mismatch` |
  | `api-idmock-break-oidc-2` | `TestOIDCFlow_Success`'s nonce tampered | `callback: got 400, want 302 … body nonce mismatch` |
  | `api-idmock-break-iss` | `SkipIssuerCheck` in the OIDC verifier, before the new tests | all 82 pass: the gap |
  | `api-idmock-break-iss-oidc-2` | `SkipIssuerCheck`, `oauth_oidc.go:242` | the OIDC test fails: 302 instead of 400, access and refresh cookies set, no record; the Google test passes |
  | `api-idmock-break-iss-google-2` | `SkipIssuerCheck`, `oauth_google.go:81` | the Google test fails the same way; the OIDC test passes |
  | `api-idmock-break-issuerurl` | internal-host refusal removed, `sso.go:145` | 5 `sso_issuer_test.go` tests red, including `TestCreateSSO_RefusesLoopbackIssuerWhenNotListed` |
- **Structural saving:** identity-provider mock RSA key generations in one ordinary package run, 48 → 1. Before: 13 from the Google fake, 34 generic, 1 shared.
- **Timing pair** (observation only; the runs are 15 minutes apart, and the Docker VM clock runs 1-5 % fast today): package 8.81 s → 7.77 s, the control `TestRoleRecompute_SingleGroup` 0.26 s → 0.56 s.
- **Race** (`api-idmock-race3-3`, `--count 3 --race`, 45 names): 264 passes (3 × 88); no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
