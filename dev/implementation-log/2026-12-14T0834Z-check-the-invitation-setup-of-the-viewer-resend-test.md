# Check the invitation setup of the viewer resend test

## What was built

| Item | Description |
|---|---|
| `TestResendInvitation_RequiresAdmin` | Requires invitation creation to answer 202, its body to decode, and the invitation ID to be non-empty, before the viewer's resend request. The role middleware answers before the resend handler looks up the invitation, so without these checks the asserted 403 held even when no invitation had been created. |
| Setup comments in `orgs_test.go` | Four comments that described registration and login, which the caller helpers no longer perform, now describe the callers the tests use. One also named the wrong target role: the test promotes Carol to member, not admin. |
| `doAuthed` comment | States the header rule as the helper's own convention (every method but GET and HEAD) and what the CSRF middleware checks, which also exempts OPTIONS, TRACE and requests without an access cookie. |

Found by the Astra PR review of PR #366 (API-U4a pilot).

## Quality checks

- **Targeted run:** both resend tests pass (`api-u4a-review-fix`).
- **Break test:** invitation role set to `bogus-role` → `orgs_test.go:1502: create invitation: got 422, want 202`; restored.
- `go vet` and `golangci-lint` on `./internal/api/`: 0 issues.
