# Drift guard checks each side's log on its own

## What was built

| Item | Description |
|---|---|
| `TestCallerHelpersMatchRegistration` | Checks the registration warnings right after the HTTP setup (one per user), resets the capture, then requires none after the helper setup. Before, it counted both sides' records together, so a missing HTTP warning plus an unexpected helper warning would have passed. |
| Guard addresses | `alice@drift-guard.test` and `bob@drift-guard.test` (constants `driftAlice`, `driftBob`). No other test uses this domain, so records selected by email are the guard's own; `alice@example.com` is used elsewhere in the package. Display names and the org name are unchanged (`alice`, `bob`, `alice's Organization`). |
| Alice's returned org ID | Parsed with `uuid.Parse` and a fatal error naming the side, instead of `uuid.MustParse`, which would panic on a malformed ID. |
| `TestAcceptInvitation_ConcurrentAccept` comment | Says the workers return errors because `t.Fatalf` must run on the test goroutine (Go allows `t.Error` from other goroutines). |

Found by the Astra PR review of PR #383 (turn 11).

## Quality checks

- **Run** (`api-drift-review-fix`): `TestCallerHelpersMatchRegistration` and `TestAcceptInvitation_ConcurrentAccept` PASS.
- **Break** (`api-drift-break-helperlog`): `createUser` logs the SMTP-skipped warning → `testserver_registration_test.go:110: log records for alice@drift-guard.test = [...] want 0` (and Bob); restored with `git checkout`.
- `go vet` and `golangci-lint` on `./internal/api/...`: 0 issues.
