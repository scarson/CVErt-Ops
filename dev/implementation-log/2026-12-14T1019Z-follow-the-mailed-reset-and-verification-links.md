# Follow the mailed reset and verification links

## What was built

| Item | Description |
|---|---|
| `mailedToken` (`internal/api/mailbox_test.go`) | Reads a message's decoded text body (`Mailbox.Message(...).Body.Text`, PR #404). It requires exactly one link with the expected base URL and route and a 64-digit hex token, and returns the token without printing it. |
| `TestForgotPassword_ExistingUser` | Takes the token from the reset email's link (`http://localhost:8080/reset-password?token=`) and posts it as the reset page does. It requires 200, then a login with the new password. |
| `TestResendVerification_Authenticated` | Takes the token from the resent verification email (not the registration one), posts it to `verify-email` as the page does, requires 200, then `email_verified` true for the user. |

## Key decisions

- The tests follow the link instead of checking the token through the store's hash lookup, because that is what the user does (the orchestrator's preference). Following it does not change what either test is about.
- The database stores only a token's hash, so the link cannot be rebuilt from it. The text body is used because it carries the link once; the HTML body carries it twice.

## Quality checks

- **Run** (`api-u3-p4`): both tests PASS.
- **Breaks**, each a one-character change to the mailed token before following it, removed afterwards:
  - `api-u3-break-link-reset` → `auth_password_reset_test.go:97: reset with the emailed link's token: got 400, want 200`.
  - `api-u3-break-link-verify` → `auth_email_verification_test.go:262: verify with the emailed link's token: got 400, want 200`.
- `go vet ./internal/api/`: clean.
