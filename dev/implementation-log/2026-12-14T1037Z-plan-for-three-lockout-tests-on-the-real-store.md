# Plan for three lockout tests on the real store

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u11-lockout-real-store-plan.md` | `TestDBLockout_CaseInsensitive`, `_DifferentEmails` and `_AdminUnlockWorks` run the lockout manager over the real store on a test database instead of `mockLockoutStore`, which keeps one counter for every email, so the tests could not fail. Names kept; the other six tests keep their fakes. Each rewritten test gets a break of the behaviour it names. Phase 1 is claimed. |

## Key decisions

- Chosen by the orchestrator (option (a) in `DECISIONS.md`, "Three tests that assert only their own fake"), with Sam's go-ahead to decide.
- Plan review: one Astra round (turn 18).
  - The global-count break keeps the email parameter. `WHERE true` would drop `$2`, which pgx refuses, so the break would only have shown failed setup.
  - The admin-unlock test reads the stored state before `Check`, because `Check` clears an expired lock itself.

## Quality checks

- Docs only.
