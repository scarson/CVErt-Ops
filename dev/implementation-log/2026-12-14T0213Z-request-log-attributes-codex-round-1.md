# Request log attributes: codex review round 1

Codex (`gpt-6.3-astra`, high) reviewed PR #311 (log-capturing API tests) and PR #314 (request context log
attributes) at `8a314287`. #311 was approved and merged; its one minor finding is fixed here. #314 had two major
and two minor findings, all fixed.

## What was built

| Finding | Fix |
|---|---|
| Major: the SCIM group-mapping PATCH, an admin route, logged the affected member as `user_id`, so the record lost the admin | Every SCIM log call that names the affected user uses `target_user_id`, the key security events and audit details already use. `user_id` always names the caller |
| Major: handlers that check their own access token (`/auth/me`, change password, accept invitation, resend verification, MFA management and enrollment, OIDC identity link) logged no `user_id` | `activeAccessToken` parses the token, checks the account (`accessTokenAccountActive`) and returns the context with the caller as `user_id`; those handlers and `resolveAccessTokenUserID` / `resolveEnrollmentUserID` use it. A validated pending token (enrollment, password reset) sets `user_id` the same way |
| Minor: an inline group (`slog.Group("", ...)`) hid its keys from the duplicate check, and an empty group reserved a key slog's handlers drop | `addWrittenKeys` collects keys as slog's handlers write them: members of an inline group count, an empty group or an empty key does not |
| Minor: the fix-status and merge log tests no longer proved the record used the call's context, and read the whole buffer | Each gives its context a unique `request_id` and selects its records with `CapturedLog.JSONRecords` |
| Minor (#311): `TestWriteDryRunFailure` decoded the whole buffer as one record, and `TestDryRun_StatementTimeoutAnswersTimeLimit` failed on any error-level record | The first selects by a per-subtest `request_id`; the second checks only records carrying its org ID |
| Nit (#311): the middleware test lost the default-logger path | Already covered by `TestContextLoggerMiddleware_RequestIDOnDefaultLoggerRecords` in #314 |

## Key implementation decisions

- **`target_user_id` rather than leaving SCIM-token routes on `user_id`.** SCIM token requests have no caller
  user, so their records could keep `user_id`, but one key meaning one thing (the caller) keeps queries simple,
  and `recomputeSCIMRole`'s logging is shared by the token routes and the admin route.
- The branch merged `origin/dev` (with #311) first, so the review's SCIM call sites are those on `dev`.

## Quality checks

- New tests failed first: `TestGroupMapping_RoleChangeLogNamesCallerAndMember` (admin and member differ),
  `TestResendVerification_LogRecordNamesCaller`, `TestHandler_InlineGroupKeyWinsOverContext`,
  `TestHandler_EmptyGroupDoesNotHideContextAttribute`.
- Break-test: logging the merge warning with `slog.Warn` (no context) fails `TestIngest_LongPackageNameIsLeftOut`.
