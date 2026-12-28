# Second-enrollment test completes the email challenge instead of skipping

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Fix for a low-severity finding of the second Codex review: a test skipped its only assertion.

## What was built

| Change | File | Description |
|---|---|---|
| Test | `internal/api/auth_mfa_test.go` | `TestTOTPConfirm_SecondEnrollment_NoRecoveryCodes` signed in a user with `email_otp` enrolled, got a pending token (correctly), and skipped, so its check that a second enrollment returns no recovery codes never ran. It now completes the MFA challenge (`mfa/challenge` with `email_otp`, then `mfa/verify` with a code the test stores, as the other email-code tests do because the emailed code is stored only as a hash), uses the access token from verify to enroll TOTP, and checks that the confirmation returns no recovery codes. There is no skip. |

## Quality checks

- The test passes, and was break-tested: with `generateFirstEnrollmentRecoveryCodes` generating codes on every enrollment, it failed ("expected 0 recovery codes on second enrollment, got 10"); `auth_mfa.go` was then restored with `git checkout`.
- `go test ./internal/api/ -run 'TestSignInState|MFA|TOTP|EmailOTP|Pending|Login|Enroll|ChangePassword|Challenge|ForcedPassword|ProviderSignIn' -count=1`: pass, 233 test and subtest passes, no skips.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
