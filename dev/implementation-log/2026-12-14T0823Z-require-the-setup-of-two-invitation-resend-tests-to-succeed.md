# Require the setup of two invitation resend tests to succeed

## What was built

| Item | Description |
|---|---|
| `TestResendInvitation_AlreadyAccepted` | Requires the invitation to be created (202) and decoded, exactly one invitation in the database, and Bob's acceptance to answer 200, through `doAcceptInvitation`. Before, every one of those steps ignored its error, and the acceptance was skipped when no invitation was found, so the 409 the test asserts could come from something other than an accepted invitation. |
| `TestResendInvitation_RequiresAdmin` | Requires the viewer membership insert to succeed. Before, its error was ignored, so the asserted 403 could come from the missing membership instead of the viewer role. |

## Quality checks

- **Targeted run:** both tests pass. `golangci-lint` on `./internal/api/...`: 0 issues.
