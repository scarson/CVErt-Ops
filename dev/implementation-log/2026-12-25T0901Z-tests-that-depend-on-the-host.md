# Three tests no longer depend on the host's line endings or clock

> **Date:** 2026-12-25
> **Branch:** `claude/test-audit-local-fixtures`
> **Context:** test-suite audit. Checking PR #574 on this Windows host showed two tests failing for reasons outside the code. The search for similar tests found a third. No production Go code or SQL changes.

## Email template line endings

- **Cause:** `internal/notify/render.go` embeds `templates/*.tmpl` as they are checked out. With `core.autocrlf=true` they had CRLF, so `TestRenderDigest_Title`, which checks that the heading ends in `\n`, failed. A binary built from such a checkout also renders its emails with CRLF. The bytes sent are the same either way, because go-mail's quoted-printable encoding normalises line endings.
- **Fix:** `.gitattributes` gets `internal/notify/templates/*.tmpl text eol=lf`, as it already has for the embedded `docs/agents.md` and `internal/mcpserver/rulelanguage.txt`.
- **Existing Windows checkouts keep their CRLF copies**, because git does not rewrite files whose content did not change. To refresh them: `rm internal/notify/templates/*.tmpl`, then `git checkout -- internal/notify/templates`.
- **Other text checked:** nothing else needs a change.
  - `internal/feed/generic/presets/*.yaml` is embedded and has CRLF here. It is parsed as YAML, and no test compares its line endings.
  - `internal/alert/dsl/testdata/where.golden` is not embedded. Its test replaces CRLF before comparing, and passes with CRLF.
  - `migrations/*.sql` is embedded, outside `internal/`, and has CRLF here. No test was found that compares its line endings.

## Session tests and the database clock

- **Cause:** `CreateBrowserSession` stores `created_at` as `LEAST(server time, now())` (`internal/store/queries/browser_sessions.sql:8`), so a server clock that runs ahead cannot make a session look recent for longer. The database's clock is the Docker VM's. On 2026-12-25 it was behind the host by 26 ms at 08:53 UTC and by 31 to 37 ms at 08:54.
- **`TestCreateBrowserSession_StoresSessionAndToken`** expected the server's time exactly. It now reads the database's clock before and after the insert.
  - `LEAST(p, T)`, with `T` between the two readings, lies between `min(p, before)` and `min(p, after)`. `requireStartedAt` checks that range.
  - When the server's time is not after the first reading, the range is that one value, as strict as before.
- **`TestCreateBrowserSession_StartIsNotAheadOfTheDatabase`** uses the same check. Before, it accepted any `created_at` that was not after the database's time, however old.
- **`TestGetSignInState`** asked whether a session created exactly one window ago by the host's clock is recent by the database's. It now takes its time from the database's clock, which the query measures by, so a session that began one window before that reading is always past the window when it is asked about. This tests the stale side of the boundary. It does not tell `>=` from `>`.

## How the affected tests were found

All 105 test functions in the four store test files that use `testNow()` were run with `testNow()` shifted by 2 s, in both directions, on the unchanged code. With the database behind, exactly two failed: `StoresSessionAndToken` and `TestGetSignInState`. With it ahead, none did. The shift also gives a red that does not depend on the clock's state: the real offset had disappeared by 08:57 UTC, and the unchanged tests then passed 20 times out of 20.

## Quality checks

Runner `test-targeted`. Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-25\runs\alert-notify\`.

| Label | What | Result |
|---|---|---|
| `lf-templates-red`, `lf-templates-green` | `TestRenderDigest_Title` after the refresh commands above, without and with the attribute | FAIL 3 of 3 (files CRLF), PASS 3 of 3 (files LF) |
| `lf-notify-whole` | whole `internal/notify` | PASS, 762 cases |
| `session-db-behind-before`, `session-db-ahead-before` | the 105 functions on unchanged code, `testNow()` shifted | 2 of 182 cases fail; none fail |
| `session-in-step-after`, `session-db-behind-after`, `session-db-ahead-after` | the same on this branch | PASS, 182 cases each |
| `session-cases-before` | unchanged code, no shift | PASS, 182 cases; `diff-cases` against `session-in-step-after` is SAME |
| `session-race3` | the three changed tests, `--race --count 3` | PASS, no race |

Breaks, each in the generated query (`browser_sessions.sql.go`) and restored with `git checkout --`. The first three were also run with the database 2 s behind:

| Break | No artificial shift | Database 2 s behind |
|---|---|---|
| Server time stored without `LEAST` | `StoresSessionAndToken` and `StartIsNotAhead` fail | the same two fail |
| `created_at` a day too old | all three fail | all three fail |
| Database time stored, server time ignored | `StoresSessionAndToken` and `TestGetSignInState` fail | `TestGetSignInState` fails |
| Sign-in window one second too long | `TestGetSignInState` fails | not run |

- **First row, no artificial shift:** the VM's clock was a few milliseconds behind during that run. With the clocks exactly in step, `StoresSessionAndToken` can pass, because the server's time is then the right value to store. `StartIsNotAhead` fails in every clock state.
- **Third row:** `StoresSessionAndToken` passes with the database behind, because the database's time is then the right value to store. `TestGetSignInState` fails in every clock state: its session is an hour old.

`golangci-lint run ./internal/store/...`: 0 issues.

## Limits

- `requireStartedAt` assumes that the database's clock does not step backwards between the two readings.
- When the server's time is after the first reading, `requireStartedAt` accepts any value in the few milliseconds between the readings. That is always so in `StartIsNotAheadOfTheDatabase`. So a query that used `clock_timestamp()` or `statement_timestamp()` in place of `now()` could pass all three tests. No narrower range follows from the two readings.
