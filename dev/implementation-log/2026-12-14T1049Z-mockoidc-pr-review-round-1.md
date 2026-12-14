# MockOIDC options PR review, round 1

**Date:** 2026-12-14
**Branch:** `claude/test-audit-mockoidc-options` (PR #418)
**Plan:** `dev/plans/2026-12-14-mockoidc-options-plan.md` (test-suite audit, infra area, D8 unit 8)

## What changed

Round 1 of the PR review (Astra, `codex-collab` session `cvert-testaudit-infra`, turn 26) found the PR mergeable with no regression. It raised five points, all applied:

- **`newMockOIDCConfig` rejects bad paths.**
  - It rejects a key-set path of `/token` or the discovery path. The handler routes the key-set path first, so such a path would answer the token exchange with a key set, or the discovery request with keys.
  - It rejects an empty or relative authorization or key-set path, because discovery appends the paths to the server URL.
  - The new `TestNewMockOIDCConfig_RejectsBadPaths` covers all six bad paths, and accepts `/jwks` with `/auth`.
- **The Google test's last check can now fail.** Before, it compared Google's key ID with a constant it had already pinned. It now reads a generic shared-key mock's key set and requires three things: its ID is `sso-test-key`, its modulus equals Google's, and the two IDs differ.
- **The map-copy test also changes the caller's map between building the option and applying it.** So a saved option no longer passes on the copy made when it is applied alone.
- **The Google test asserts the token's issuer.**
- **The plan's Overall line now matches its table.**

## Quality checks

- The seven OIDC tests pass: 7 cases (`20261214T104831Z-infra-u8-r1.jsonl`).
- A break test for the path check follows this commit.
- `golangci-lint run ./internal/testutil/...`: 0 issues.
