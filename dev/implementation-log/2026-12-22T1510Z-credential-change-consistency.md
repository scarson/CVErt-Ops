# Consistent checks on refresh, remembered devices, current passwords and resets

Sibling paths in the credential code applied different checks. Each fix below
makes one path do what its siblings do. The rules are in PLAN.md §7.1 and §7.4.

## What was built

- `RefreshBrowserSession`: the reuse branch makes the stale-version and
  disabled-user checks of the other two branches, through one helper. A refresh
  token issued before the last `token_version` increment is refused and increments
  nothing, so it cannot sign its user out repeatedly.
- `ValidateRememberDeviceToken` applies the current org policy and the policy's
  day count, measured from the token's creation, when a device token is used. A
  policy that cannot be read means MFA is required.
- `UpdatePasswordHash` and `ResetPassword` share `replacePassword`, which in one
  transaction sets the hash, increments `token_version`, deletes the user's
  remember-device tokens, clears `force_password_reset` and invalidates the user's
  password reset tokens. `ForcePasswordReset` does the same for an admin's forced
  reset, except that it sets the flag and keeps the hash.
- Writes that follow a check are conditional on the `token_version` the request was
  accepted at: the password of change-password (`ErrTokenVersionChanged`, answered
  as an ended session), the increment of a detected token reuse
  (`RevokeTokenVersion`) and a remembered device. Sessions and pending tokens are
  issued at that version or at the one the write returned.
- `RemoveMFAMethod` checks the mandate, deletes the method and, with the last one,
  the recovery codes and remembered devices, in one transaction under the lock on
  the user's row.
- `verifyCurrentPassword` is the one check of a signed-in user's password
  (change-password, MFA method removal, recovery code regeneration). It uses the
  sign-in lockout counter and security events; the callers apply the auth rate
  limit.
- `Store.ResetPassword` consumes the token and sets the password in one
  transaction. The handler checks the token and hashes first.

## Decisions

- **Reuse does not end the browser session.** The increment already stops every
  refresh token and device-bound operation of the session. Ending the row as well
  would only add a closed-session warning for the other holder of the token.
- **A refused refresh clears no cookies.** Tabs share one cookie jar, so a late 401
  could delete the cookies another tab has just been given. A test pins this.
- **A correct current password clears the lockout counter only without MFA.**
  Password and MFA failures share the counter. Someone who knows the password could
  otherwise clear their failed code guesses here.
- **A disabled user's reset token is consumed**, and no password is set.

## Gotchas

- The `users` row is locked before `mfa_challenges` and `password_reset_tokens`
  rows. `ResetUserMFA` took them in the other order and deadlocked with a password
  change (SQLSTATE 40P01) as soon as the change deleted device tokens; it now
  increments `token_version` first. AUTH-23 in `dev/implementation-pitfalls.md`
  records the order.
- `ResetPassword` reads the token without a lock, locks the user, then consumes the
  token. The unlocked read only finds the user; the consuming update decides.
