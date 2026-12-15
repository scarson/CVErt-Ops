# Identity mocks PR review corrections

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-identity-mocks-shared-key-plan.md` | Applies Astra's PR review of #484 (turn 31, "the code is ready"); no code change. |

The plan changes:
- **Historical coverage, worded precisely.** The base already had 11 `NewMockGoogle` calls sharing a key. The first shared-key `iss` break on this branch skipped only the OIDC verifier.
- **The timing pair is the matched 82-case pair.**
- **Four more builder callers**, run before and after.
- **What sharing gives up:** within a same-kind pair, `iss` is the distinguishing validation.
- The Step 3c note: the failing case is the HTTPS loopback literal.

## Key decisions

- **Corrections to `2026-12-14T2120Z-identity-mocks-share-one-signing-key.md`.** That entry is left as committed, and these replace its statements:
  - "with independent keys" means the remaining independent mocks, not counting the 11 shared `NewMockGoogle` calls;
  - "No test has ever sent another issuer's token" is limited to the selected suite at the base commit;
  - the timing pair is `api-idmock-before` against `api-idmock-after`, both 82 cases and started 5 min 43 s apart: package 8.81 s → 8.86 s, control 0.26 s → 0.97 s, essentially unchanged. The 15-minute 82 → 88 comparison is not the pair.

## Quality checks

- **The four builder callers:** `TestIdentityLinking_NoSSOConnection`, `TestOIDCLogin_InvalidConnectionID`, `TestOIDCLogin_NonexistentConnectionID` and `TestOIDCStart_UnlistedPrivateIssuerIsNotFetched`.
  - `api-idmock-builder-before`, run on `c506a1a1` in a detached worktree since removed: `STATUS: PASS`, `CASES: 4`.
  - `api-idmock-builder-after`, on the branch: `STATUS: PASS`, `CASES: 4`; `diff-cases` SAME.
