# 2026-12-25 10:07Z — archive tests ask Seek, not Stat, whether a file is closed

**Plan:** `dev/plans/2026-12-25-feed-archive-closed-probe-plan.md` (root cause, with Go source lines).

**What was built.** `requireGone` in `internal/feed/archive_test.go` and `archiveFileGone` in `internal/feed/mitre/walk_test.go` call `Seek(0, io.SeekCurrent)` to ask whether an archive file is closed. They called `Stat`. Two comments that said the ingest handler does not close adapters are corrected; it does.

**Why.** Four tests failed on Windows in the campaign's final full-suite run, and passed on Linux. The production code closes and removes the archive on both systems. Only the probe was wrong: on Windows, `Stat` on a closed `os.File` returns the system's invalid-handle error, not `os.ErrClosed`.

**Evidence**, on this Windows host.
- Case set: 24 cases in the two packages. Six change from fail to pass (four tests and two subtests), and nothing else changes. All pass under `-race -count 3`, except the one skipped on Windows.
- Six breaks that leak the archive in the production code each fail the tests that cover them.
- `golangci-lint` on both packages is clean.
- Astra turn 034 confirmed the root cause and found no exit path that leaks the archive. Its two documentation nits are applied.

**Gotcha.** To ask whether an `os.File` is closed, use a call that checks for that first on every system, such as `Seek`. `Stat` does not on Windows.

**Also in this PR.** The plan of PR #595 (`dev/plans/2026-12-25-store-merge-last-findings-plan.md`) records its merge commit, `e1cd307e`.
