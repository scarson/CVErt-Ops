# MockOIDC options and a Google preset

**Date:** 2026-12-14
**Branch:** `claude/test-audit-mockoidc-options`
**Plan:** `dev/plans/2026-12-14-mockoidc-options-plan.md` (test-suite audit, infra area, D8 unit 8; finding INFRA-11 and the api session's request)

## What was built

`NewMockOIDC(t, opts ...MockOIDCOption)` in `internal/testutil/mock_oidc.go` keeps today's defaults, so the 14 existing calls are unchanged. Its options:
- `WithAuthorizationPath` and `WithKeySetPath` change the two endpoint paths.
- `WithKeyID` changes the signing key's ID.
- `WithClaims` adds ID-token claims. It copies the map at the top level, and repeated calls merge.
- `WithSharedKey` signs with one 2048-bit key, generated once per binary through a `sync.Once` with a cached error.

`newMockOIDCConfig` applies the options and rejects the seven claims the mock sets itself. `NewMockOIDC` turns that error into `t.Fatalf`.

The subject, email and audience are set through the config before `httptest.NewServer` starts, through an unexported `withIdentity`. This avoids a race with the token handler, which reads those fields without a lock. The exported `Sub`, `Email` and `ClientID` fields keep their meaning.

`NewMockGoogle(t)` is `NewMockOIDC` with the values the api tests use from Google's fake:
- endpoints `/auth` and `/jwks`, and key ID `test-key-1`;
- subject `google-sub-12345` and email `guser@example.com`, with `email_verified` true;
- audience `test-google-client-id`, and the shared key.

The api session confirmed that no test needs the Google mock's key to differ from another mock's. The orchestrator decided that keys stay independent by default.

## Tests

The new file `internal/testutil/mock_oidc_test.go` has six tests. Each ID token is verified strictly against the key set the mock serves: RS256 only, exactly one key whose ID matches the token's, RSA/sig/RS256 metadata, and the parse error returned to the test.

- `TestNewMockOIDC_DefaultsUnchanged` checks literal defaults: discovery, the key ID, the token envelope, exactly the seven claim names and their values, and the audience through `GetAudience`.
- `TestNewMockOIDC_OptionsChangePathsKeyIDAndClaims` checks the paths, that `/keys` is 404 once the key set moves, and the key ID and extra claim.
- `TestWithClaims_CopiesTheMapAndMerges`.
- `TestNewMockOIDCConfig_RejectsReservedClaims` tests all seven reserved names, and accepts `email_verified`.
- `TestNewMockOIDC_KeysIndependentUnlessShared`: two default mocks refuse each other's tokens with `jwt.ErrTokenSignatureInvalid`, and two shared mocks accept each other's.
- `TestNewMockGoogle_ServesGoogleValues` also checks that the preset serves the shared key's modulus under its own key ID.

## Quality checks

- Baseline: 77 cases (`20261214T104006Z-infra-u8-before.jsonl`).
- Red: BUILD_FAIL on the missing options (`20261214T104132Z-infra-u8-red.jsonl`).
- Green: 6 cases (`20261214T104212Z-infra-u8-green.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- The 14 existing callers are in `internal/api` and were not run here. The PR's "Test: API" CI job runs them.
- Logs are under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`. The break tests follow this commit.
