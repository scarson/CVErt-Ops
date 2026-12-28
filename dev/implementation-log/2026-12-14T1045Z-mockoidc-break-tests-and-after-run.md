# MockOIDC options: break tests and after-run

**Date:** 2026-12-14
**Branch:** `claude/test-audit-mockoidc-options`
**Plan:** `dev/plans/2026-12-14-mockoidc-options-plan.md` (test-suite audit, infra area, D8 unit 8)

## Break tests

All six ran after the commit that added the options. Each started from a clean tree and was restored with `git checkout -- internal/testutil/mock_oidc.go`, and the tree was clean after the last one. Logs are `20261214T1043..1044Z-infra-u8-break<N>.jsonl` under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`.

1. **`WithSharedKey` ignored.** Two failures:
   - "two WithSharedKey mocks serve different keys", and the cross-verification fails with `crypto/rsa: verification error`;
   - "NewMockGoogle does not serve the shared key".
2. **The default uses the shared key.** Two failures:
   - "two default mocks serve the same key";
   - "a default mock's token against another default mock's keys: `<nil>`, want a signature error". The strict default is what the orchestrator asked to pin.
3. **The claims map aliased, with no copy:** `team = blue, want red: the caller's later change reached the mock`.
4. **The handler serving `/keys` whatever `WithKeySetPath` says:** `GET /keys = 200, want 404`, and `/jwks` 404.
5. **`NewMockGoogle` without `email_verified`:** the Google claims assertion fails.
6. **`nonce` no longer reserved:** `WithClaims("nonce") error = <nil>, want one naming the reserved claim`.

## After-run

- The baseline list plus the six tests: 83 cases pass (`20261214T104455Z-infra-u8-after.jsonl`).
- `diff-cases` against the baseline (`20261214T104006Z-infra-u8-before.jsonl`): REMOVED 0, ADDED 6, STATUS_CHANGED 0.

The plan's status table and banner record the commit.
