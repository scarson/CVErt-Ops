# 2026-12-14 21:00Z — Lint forbids replacing the default logger by hand in tests

**What was built.** `.golangci.yml` enables `forbidigo`, with two rules for `_test.go` files outside `internal/testutil/defaultlog`:
- `slog.SetDefault`;
- `log.SetOutput`, `log.SetFlags` and `log.SetPrefix`.

Each message points to `defaultlog`.

**Why.**
- `slog.SetDefault` with a handler other than slog's own also redirects the standard `log` package and clears its flags. Restoring slog's default does not undo that.
- So a test that swaps the logger by hand loses every later default-logger line in its test binary. `internal/api`'s `TestMCPHTTP` printed 0 of its 79 server lines that way.
- `defaultlog` (PR #457) restores both. All 14 hand-made swaps were converted to it (PRs #455, #460, #461). This rule keeps new ones out.

**Decisions.**
- **`analyze-types: true`,** so the rules match the package, not the text. Import aliases and function values are caught.
- **Test files only, via `path-except`.** `cmd/cvert-ops/main.go` sets the default logger at startup.
- **`defaultlog` excluded,** since it is the one place that makes these calls.
- Sam approved both rules on 2026-12-14, after the infra session's assessment.

**Quality checks.**
- `golangci-lint config verify`: OK.
- Full `golangci-lint run ./...` (v2.15.0): 0 issues.
- Break check: a temporary test file with a direct call, an aliased call, a function value and the three `log` setters got 6 findings. The same call in a non-test file got none, and `defaultlog`'s own tests got none.
- Logs: `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/forbidigo-*.txt`.
