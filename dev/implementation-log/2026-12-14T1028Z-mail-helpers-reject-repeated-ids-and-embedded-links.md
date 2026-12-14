# Mail helpers reject repeated IDs and embedded links

## What was built

| Item | Description |
|---|---|
| `wantMail` (`internal/api/mailbox_test.go`) | Also requires every message ID to be unique. Before, `requireNewID` could pass on before `A, B` and after `A, A, C`, losing `B`, because it counted earlier IDs without checking for repeats. |
| `mailedToken` | Requires the link to be a whole whitespace-separated word starting with the expected URL, as well as the only occurrence of it. Before, a malformed link with characters right before the expected URL would still have yielded the token. |

Found by the Astra PR review of PR #411 (turn 17).

## Quality checks

- **Run** (`api-u3-review-fix`, the 27 names): `STATUS: PASS`, `CASES: 27 (pass 27, fail 0, skip 0)`.
- **Break** (`api-u3-break-link-boundary`): `TestForgotPassword_ExistingUser` looks for the link without its `http://` → `auth_password_reset_test.go:92: … 0 words start with localhost:8080/reset-password?token=, want 1`. Restored with `sed` on the same line.
- The repeated-ID check has no break: the sink never repeats an ID, and making it do so would need a change to `internal/testutil`.
- `go vet ./internal/api/`: clean.
