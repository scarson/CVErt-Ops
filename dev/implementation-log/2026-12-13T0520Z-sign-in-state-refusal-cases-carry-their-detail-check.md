# Sign-in-state refusal cases carry their detail check

## What changed

- `TestSignInState_RefusesInvalidPendingSession` chose the cases that must carry the shared "session invalidated" detail with a map keyed by subtest name. A renamed case would have dropped out of the check silently. Each case now has a `refusedAfterUserLoad` field, set on "unknown user", "token version incremented" and "disabled user".

## Checks

- `go test ./internal/api/ -run TestSignInState -count=1`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
