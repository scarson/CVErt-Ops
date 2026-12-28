# 2026-12-14 21:00Z — Lint forbids replacing the default logger by hand in tests

**What was built.** `.golangci.yml` enables `forbidigo`, with two rules for `_test.go` files outside `internal/testutil/defaultlog`:
- `slog.SetDefault`;
- `log.SetOutput`, `log.SetFlags` and `log.SetPrefix`.

Each message points to `defaultlog`.

**Why.**
- `slog.SetDefault` with a handler other than slog's own also redirects the standard `log` package and clears its flags. Restoring only slog's built-in default does not undo that.
- So a test that swaps the logger by hand loses every later default-logger line in its test binary, until the `log` package's writer is restored. `internal/api`'s `TestMCPHTTP` printed 0 of its 79 server lines that way.
- `defaultlog` (PR #457) restores both. All 14 hand-made swaps were converted to it (PRs #455, #460, #461). This rule keeps new ones out.

**Decisions.**
- **`analyze-types: true`,** so the rules match the package, not the text. Import aliases and function values are caught.
- **Test files only, via `path-except`.** `cmd/cvert-ops/main.go` sets the default logger at startup.
- **`defaultlog` excluded,** since it is the one place that makes these calls.
- **`exclude-godoc-examples: false`,** so `Example` functions are checked too. forbidigo skips them by default: a temporary `Example` calling `slog.SetDefault` got no finding before this setting, and one after.
- **Not caught: the logger's methods.** `log.Default().SetOutput(w)` and `(*log.Logger).SetOutput(log.Default(), w)` mutate the same global logger, and the rule does not see them. Forbidding the `*log.Logger` methods would also forbid configuring a private logger, so they stay allowed. There is no such use today.
- Sam approved both rules on 2026-12-14, after the infra session's assessment.

**Quality checks.**
- `golangci-lint config verify`: OK.
- Full `golangci-lint run ./...` (v2.15.0): 0 issues.
- Astra review, turn 45: mergeable. Applied: example checking, the methods limitation documented, the cause worded precisely.
- Break check: a temporary test file with a direct call, an aliased call, a function value and the three `log` setters got 6 findings. The same call in a non-test file got none, and `defaultlog`'s own tests got none.
- Logs: `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/forbidigo-*.txt`.
