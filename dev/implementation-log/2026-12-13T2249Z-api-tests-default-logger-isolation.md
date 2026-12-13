# API tests: default logger isolation

`TestCreateInvitation_EmailFailureDoesNotBlock` failed now and then in full `go test ./...` runs and passed when
its package ran alone. It called `t.Parallel()` and replaced the process-wide default slog logger to check the
"invitation email failed" warning. `TestRequireSiteAdmin_UnknownUser_500` did the same, so when both ran
together each replaced the other's handler and missed its own record. With `-count=20` they failed in most
iterations, each buffer holding the other test's line.

## What was built

- `captureDefaultLog(t, format, opts)` in `internal/api/default_log_capture_test.go`: replaces the default logger
  with a text or JSON handler writing to a locked buffer, and restores the slog default and the standard `log`
  package's writer and flags when the test ends. It calls `t.Setenv`, so the testing package panics if the same
  test calls `t.Parallel`, in either order.
- The ten tests in `internal/api` that replaced the default logger use it; the two parallel ones no longer call
  `t.Parallel`. The two copies of a locked log buffer (`lockedBuffer` in `auth_test.go`, `lockedLog` in
  `channel_test_notification_test.go`) are gone.
- `TestContextLoggerMiddleware_InjectsRequestID` no longer touches the default: it puts its own logger in the
  request context with `logpkg.WithLogger`, which the middleware enriches, and runs in parallel.
- A testing-pitfalls §16 entry (`dev/testing-pitfalls.md`).

## Key implementation decisions

- **Serialize the capturing tests instead of injecting a logger into `Server`.** Production code in
  `internal/api` logs through the default logger at 518 call sites (512 `slog.XxxContext`), so a `Server`
  logger would mean changing all of them. Go runs a non-parallel top-level test before any parallel test
  resumes, so a test that replaces the default runs with no other test body executing.
- **`t.Setenv` as the guard.** It is the testing package's own check for a test that changes process-wide
  state. The variable it sets is read by nothing; the doc comment says so.

## Gotchas discovered

- Restoring with `slog.SetDefault(slog.New(origHandler))`, as several tests did, left the standard `log` package
  pointed at the test's buffer: `slog.SetDefault` with a non-default handler redirects `log` output and clears
  its flags, and setting the default back does not undo that. Two tests restored them; the helper now does for
  all.
- Only one call site in the package uses `logpkg.FromContext`, so the `request_id` that
  `contextLoggerMiddleware` adds to the context logger reaches almost no log line. Not changed here; recorded
  as a follow-up.

## Quality checks

- The eleven affected tests, `-race -count=5`: 55 passes, no race.
- Break-test: `t.Parallel()` restored in the invitation test made it fail with the testing package's
  "can not use t.Parallel" panic; reverted.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
