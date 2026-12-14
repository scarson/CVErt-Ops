# DBSC commit 1: browser sessions, the single-transaction refresh decision, and the sid claim

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Tasks 1, 2 and 4 (the execution table's commit 1). Sam confirmed the plan's assumed decisions on 2026-12-14 (UTC) before execution.

## What was built

- **Migrations.**
  - 000071 creates `browser_sessions` (one row per full sign-in) and `dbsc_challenges` (single-use challenges, stored as SHA-256 hashes).
  - 000072 deletes every refresh token and adds `refresh_tokens.session_id` (NOT NULL, cascading). Every user signs in again once; the project has no users other than dev testers.
  - 000073 adds the concurrent index on `session_id`.
- **Store.**
  - `CreateBrowserSession` stores a session and its first refresh token in one transaction.
  - `RefreshBrowserSession` makes the whole refresh decision under the session row's lock, in one transaction: rotation, grace, reuse, closed session (confirmed, ended or idle-expired), disabled user, version mismatch.
  - Nothing calls `RefreshBrowserSession` in production yet. Task 5 switches `/auth/refresh` to it; until then the transitional `ConsumeRefreshToken` copies the session onto each replacement token.
- **Access tokens.**
  - `AccessClaims.SessionID` is serialized as `sid` and omitted when nil.
  - `IssueAccessToken` takes the session ID.
  - Sign-in (`issueFullAuthTokens`) creates the session and names it in the access token. Refresh keeps the session.
  - The cookie helpers and the shared DBSC constants live in `internal/api/browser_session.go`.
- **Test helper.** `testutil.WaitForLockWaiters` waits until n client backends are blocked on a named query, and fails as soon as an operation it was told about finishes without waiting. It takes `testing.TB`.

## Decisions not in the plan

- **000072 opens its own transaction, and the index moved to 000073.** The project's migration runner sends each statement of a file on its own in autocommit (pgx simple protocol plus golang-migrate `MultiStatementEnabled`). The `-- migrate:no-transaction` marker therefore changes nothing at run time, and `dev/implementation-pitfalls.md` DB-19 said the opposite. DB-19 is corrected in this commit.
- **`refresh_tokens_session_idx` is a full index**, not the plan's partial one. The `ON DELETE CASCADE` lookup must also find used tokens.
- **000071 adds `browser_sessions_end_complete`**, which requires `ended_at` and `end_reason` to be set together.
- **Review additions to `RefreshBrowserSession`:**
  - An idle-expired session answers `RefreshSessionClosed`.
  - A session deleted while the call waited for its lock answers `RefreshUnknownToken`.
  - The doc comment states the lock order: session row, then token rows, then `users`.
- **Sign-in reads the clock once.** It signs the refresh JWT with `IssueRefreshTokenUntil`, so the JWT and its row take their expiry from one clock reading. The JWT's `exp` is that instant truncated to whole seconds; the row keeps microseconds.

## Reviews

- **Spec reviews.** One for Tasks 1+2 and one for Task 4.
- **Group A batch review, three rounds.**
  - Round 1, in parallel: correctness and concurrency; test quality; the plan's flagged weak spots plus security. No critical findings. 15 fixes applied, among them session-count assertions, constraint-name checks, a grants test through the application role, and the migration split.
  - Round 2 verified those fixes and found 6 minor points, all applied.
  - Round 3 was a fresh read of the whole change.

## Gotchas

- **Lock-wait counting.** `WaitForLockWait` returns as soon as any matching statement waits, so it cannot show that a second caller is also waiting. Interleaving tests with two blocked calls need `WaitForLockWaiters`.
- **A failed statement inside a migration's explicit transaction:**
  - golang-migrate has already marked the version dirty.
  - The connection keeps the aborted transaction, and its table lock, until it closes.
  - The failed advisory unlock is joined to the migration error.

## Verification

V1 as extended during review passes on the committed tree. V1 runs:
- build and vet;
- the whole `./migrations` package;
- `./internal/store`, `./internal/auth`, `./internal/retention` and `./internal/testutil`;
- golangci-lint;
- the whole `./internal/api` package;
- `TestNewAPIServer_AuditsMutations`.
