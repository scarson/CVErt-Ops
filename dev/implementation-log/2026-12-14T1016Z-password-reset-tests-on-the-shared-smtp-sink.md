# Password-reset tests on the shared SMTP sink

## What was built

| Item | Description |
|---|---|
| `newPasswordResetServer`, `newPasswordResetMFAServer`, the inline config of `TestResetPassword_NoMFA_Mandated_ReturnsPendingToken` (`internal/api/auth_password_reset_test.go`) | Send to the binary's shared SMTP sink instead of host port 1025, which is the developer's Mailpit when it runs and refused every send on this host. Signatures unchanged. |
| The 14 password-reset tests (12 in `auth_password_reset_test.go`, 2 in `disabled_account_test.go`) | Every user has its own mailbox, and every registration, request body, lookup and login uses that address. |

What each test now requires:
- After registration, exactly one verification email.
- `TestForgotPassword_ExistingUser`: then the reset email (sent in the background), with one new message ID.
- `TestForgotPassword_RateLimit`: the verification email plus three reset emails before the fourth request, and an unchanged mailbox after it.
- `TestResetPassword_ValidToken`: the verification and reset emails.
- `TestForgotPassword_NonexistentUser` and the two disabled-account tests: an empty mailbox.
- `TestResetPassword_InvalidToken`: unchanged.

## Key decisions

- **Subjects compared as a multiset.** The two subjects are constants in `mailbox_test.go`, and mailbox contents are compared regardless of order, so a mailbox needs exactly the expected emails.
- **Empty snapshots.** An empty-mailbox check shows nothing arrived by then. It cannot prove that a wrongly placed background send would never arrive.
- **Before this change.** In `api-u3-before`, 15 deliveries to `localhost:1025` were refused ("actively refused it"): 10 verification and 5 reset emails, which produced 25 warning records that no test checked. Each refused verification is logged twice, by the sender and by registration.

## Quality checks

- **Run** (`api-u3-p3`, all 27 names): `STATUS: PASS`, `CASES: 27 (pass 27, fail 0, skip 0)`.
- **Breaks**, each restored with `sed` on the same line:
  - `api-u3-break-reset-noverify`, `SMTPHost: ""` in `newPasswordResetServer`: the seven registering tests on it FAIL on their verification wait ("want 1 messages, saw 0" at `auth_password_reset_test.go:60,126,178,242,278,345,382`). `_NonexistentUser`, `_InvalidToken`, the two disabled-account tests and the MFA tests PASS.
  - `api-u3-break-reset-subject`, a wrong expected reset subject: `_ExistingUser`, `_RateLimit` and `_ValidToken` FAIL on the reset receipt (`:89,143,190`) after their verification receipt passed.
  - `api-u3-break-resetmfa-noverify`, `SMTPHost: ""` in the MFA builder and the inline config: the three MFA tests FAIL on their verification wait (`:502,581,627`).
- `go vet ./internal/api/`: clean.
