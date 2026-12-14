# Three lockout tests on the real store

## What was built

| Item | Description |
|---|---|
| `TestDBLockout_CaseInsensitive` (`internal/api/lockout_test.go`) | A user `victim@example.com` on a test database; three failures under three casings with threshold 3. The stored state must be 3 and locked, and `Check` must be locked for two casings. `users.email` compares case-sensitively, so only the manager's lowercasing makes the failures count. |
| `TestDBLockout_DifferentEmails` | Two users; five failures for one. The stored state must be 5 and locked for it, 0 and unlocked for the other; `Check` locks the first and allows the second. |
| `TestDBLockout_AdminUnlockWorks` | Five failures lock the user (checked through `Check` and the stored state). `Store.AdminUnlockUser` must succeed and leave the stored state 0 and unlocked, read before `Check`, because `Check` clears an expired lock itself. Then `Check` allows. The test no longer resets fields by hand. |
| `requireLockoutState` | Reads a user's stored lockout state, failing at once if it cannot be read, and compares count and lock. |
| ABOUTME and doc comments | The file says which tests use fakes and which the real store; each rewritten test has a doc comment. |

## Key decisions

- Before, the three tests ran the real manager against `mockLockoutStore`, which keeps one counter for every email. They passed with normalisation removed, never used a second email, and reset the fake by hand instead of calling the unlock.
- The other six tests keep their fakes. Five exercise the manager's decisions on a state the fake sets up, and `TestDBLockout_FailOpenOnDBError` needs injected errors.
- Loop counts unchanged: five failures in `_DifferentEmails` and `_AdminUnlockWorks`, three in `_CaseInsensitive`.

## Quality checks

- **Before** (`api-u11-before`, the 9 `TestDBLockout_*` tests and `TestRoleRecompute_SingleGroup`) and **after** (`api-u11-after`): `STATUS: PASS`, `CASES: 10 (pass 10, fail 0, skip 0)` each; `diff-cases` SAME.
- **Breaks**, each a temporary production edit restored afterwards (Edit tool for `lockout.go`, `git checkout` for the clean store files); `git status` clean apart from this file:
  - `api-u11-break-normalise`: lowercasing removed from `RecordFailure` → `lockout_test.go:223: victim@example.com: failed_login_count 1, locked false; want 3, locked true`, and both `Check` calls allowed (`:227`).
  - `api-u11-break-global-count`: the generated `recordLoginFailure` query's `WHERE email = $2` widened to `WHERE (email = $2 OR $2::text <> '')`, keeping both parameters → `:248: other@example.com: failed_login_count 5, locked true; want 0, locked false`, `:253` other locked.
  - `api-u11-break-unlock-noop`: `Store.AdminUnlockUser` reads the user with `GetUserByID` instead → `:198: admin-unlock@example.com: failed_login_count 5, locked true; want 0, locked false`, then `Check` still locked (`:202,205`).
- `go vet ./internal/api/`: clean.
