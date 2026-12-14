# Request context log attributes

API log lines carried no request ID. `contextLoggerMiddleware` added `request_id` to a logger it stored in the
request context, but handlers log through the process-wide default logger with `slog.XxxContext` (512 call
sites in `internal/api`), and the default handler never read that stored logger. Only two call sites in the
repository read it (`logpkg.FromContext`). PLAN.md §19.1 listed this as open; `dev/research.md` §8 had planned
a handler that adds `request_id`, `org_id` and `user_id` from the request context.

## What was built

- `internal/log`: the context carries log attributes instead of a logger. `Enrich(ctx, key, value)` adds one
  (a key the context already carries takes the new value; the parent context is not changed).
  `NewHandler(next)` wraps a handler and adds the context's attributes to every record logged with a context.
  `WithLogger` and `FromContext` are removed; their two call sites (`cves_fix_status.go`, `merge/pipeline.go`)
  log with `slog.WarnContext`.
- `newLogger` (`cmd/cvert-ops/main.go`) wraps its text or JSON handler in `logpkg.NewHandler` and takes the
  output writer, so a test can read it. `serve` and `worker` pass `os.Stderr`.
- Middleware adds `user_id` (session cookie, and API key: the key's creator) in `RequireAuthenticated`, and
  `org_id` in `RequireOrgRole` and `requireSCIMAuth`. `request_id` is added as before.
- `testutil.CaptureDefaultLog` (`internal/testutil/logcapture.go`), moved from `internal/api`, so `internal/merge`
  can use it too. Its handler is wrapped in `logpkg.NewHandler`, like the server's.

## Key implementation decisions

- **Sam approved replacing the context-stored logger with context-stored attributes**, so there is one
  mechanism, and every package that logs with a context gets the attributes without changing its call sites.
- **A key the record already sets keeps the record's value** (Sam asked for a recommendation; this was it).
  About 21 call sites log `org_id` and 27 log `user_id`. Where the value is a target user rather than the
  caller, the request is SCIM, which has no user in its context, so nothing is lost today. The JSON output
  never holds a key twice, and log queries keep using `org_id` and `user_id`. Keys added with `logger.With`
  win the same way. After `WithGroup`, the context's attributes go inside the group like the record's own; no
  code uses groups.
- **Two tests lost `t.Parallel`.** `TestLogUnreadableFixStatusSources` and `TestIngest_LongPackageNameIsLeftOut`
  captured their logs by putting a logger in the context with `WithLogger`. They now capture the default logger.
- Tests that only need the attributes a context carries write one record through a local
  `slog.New(logpkg.NewHandler(...))` with that context (`contextLogRecord`), so they stay parallel.

## Gotchas discovered

- `goimports` adds a missing `"io"` but not an aliased import such as `logpkg`, and it put
  `internal/testutil` in the third-party group of one file; both were fixed by hand.
- A `sed -i` over `internal/api/*_test.go` rewrote every file it read from CRLF to LF, including those it
  did not change; they were restored (CLAUDE.md, "Code Generators in a CRLF Checkout").

## Quality checks

- New tests: `internal/log` (attributes reach the record, record and logger keys win, no duplicates,
  derived contexts independent, the wrapped level is respected), `TestNewLogger_WritesContextAttributes`
  (both formats), `TestOrgRequest_LogAttributes` (session and API key), `TestSCIMAuth_ValidToken` (org ID,
  no user ID), and `TestCreateInvitation_EmailFailureDoesNotBlock` now checks a real handler's warning carries
  `request_id`, `user_id` and `org_id` through `Server.Handler()`.
- Break-tests: removing each `Enrich` call in the auth (session and API key), RBAC and SCIM middleware failed
  the test that covers it; restored.
- `go vet ./...` clean; `golangci-lint run --allow-parallel-runners` on the changed packages: 0 issues.
