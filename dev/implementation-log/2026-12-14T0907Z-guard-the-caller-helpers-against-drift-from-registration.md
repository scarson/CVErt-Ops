# Guard the caller helpers against drift from registration

## What was built

| Item | Description |
|---|---|
| `internal/api/testserver_registration_test.go` (new) | `TestCallerHelpersMatchRegistration`. Two fresh databases with the same default `newTestServer` config: on one, Alice and Bob register and log in over HTTP; on the other, `firstUser` and `user` create them. Each side's stored users, org and membership, and each caller's `GET /api/v1/auth/me`, are compared with the other side and with explicit expected values. |

What it checks:
- **Within each database:** the returned IDs name the stored users with the requested emails; login returns the registration's user ID with a present, empty `pending` list; Alice's returned org is her only org; Bob gets no org ID.
- **Stored users:** email, derived display name, site-admin flag, email-verified, disabled, locked, forced reset, token version, whether a password is set, and an unfiltered membership count.
- **The org:** name, tier, suspended, deleted, `mfa_required_all`, and its one member's role, active state and SCIM exemption.
- **Helper users:** login's sign-in step decision (`signInSteps`) runs on them, because they never log in.
- **`/auth/me`:** every field present and non-null, compared after IDs are normalised.
- **Logs:** exactly one SMTP-skipped warning per address, from the HTTP side.

## Key decisions

- Serial: it captures the default logger to check the warning registration logs when SMTP is unset (`CaptureDefaultLog` forbids `t.Parallel`). Measured 5.39 s alone, including the shared container's start.
- Field mismatches are `t.Errorf` and setup failures `t.Fatalf`, so one run reports every drifted field in both the stored state and `/auth/me`.
- Not compared: hash contents, IDs across databases, timestamps, refresh and verification token rows, mail, login events, token strings.
- No discrepancy found: helpers and registration match today.

## Quality checks

- **Run** (`api-drift-guard`): PASS. **Race** (`api-drift-guard-race3`, `--count 3 --race`): 3 passes, no `DATA RACE`. Output: only the container-start lines the first DB test of a binary always carries.
- **Breaks**, each in `testserver_test.go`, restored with `git checkout`:
  - (a) bootstrap org named `" Organization"` → stored org and `/auth/me` Alice differ (`testserver_registration_test.go:124,134`).
  - (b) `SetFirstSiteAdmin` block removed → stored Alice and `/auth/me` Alice differ on `IsSiteAdmin` (`:122,134`).
  - (c) `displayName = email` in `createUser` → both users, the org and both `/auth/me` answers differ (`:122-124,134,138`).
  - (d) `user` returns a random `OrgID` → `helpers: org ID "…" returned for Bob, want none`.
- `go vet ./internal/api/`: clean.
