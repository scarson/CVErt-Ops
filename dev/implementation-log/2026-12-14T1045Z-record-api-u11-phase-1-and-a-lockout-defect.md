# Record API-U11 phase 1 and a lockout defect

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u11-lockout-real-store-plan.md` | Phase 1 marked committed (`325d98fc`); Phase 2 claimed, with race and lint done. A product defect recorded in Discoveries. |

## Product defect (reported to the orchestrator, not fixed)

The database account lockout never engages for a user whose stored email has capitals.

- Registration stores the email as typed, and login finds the user by exact match.
- The lockout manager lowercases the email, and `users.email` is case-sensitive, so `RecordLoginFailure` matches no row and the lockout never starts.
- A throwaway probe, not committed (logs `api-u11-probe-mixedcase`, `-2`), gave six wrong passwords to each of two addresses:
  - lowercase: stored count 5 and locked;
  - mixed case: stored count 0 and no lock, leaving only the in-memory login rate limiter.

## Quality checks

- Docs only. The probe file was deleted after its runs; `git status` shows only the plan.
- **Race** (`api-u11-race3`, `--count 3 --race`): 10 tests × 3 passes, no `DATA RACE`.
- `golangci-lint`: 0 issues.
