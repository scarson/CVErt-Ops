# Test-suite audit: the MCP tool panic record merged in PR 523

Written at 03:47 UTC on 2026-12-15 by the campaign orchestrator.

The agent-access session fixed the observation recorded at 03:30 UTC (a
recovered MCP tool panic left no record of where it happened). Pull request
523 was squash-merged to dev at 03:47:33 UTC as `51723f3f`, by that session's
report. Confirmed by reading dev: `internal/mcpserver/catalog.go:428` writes
an ERROR record "mcp tool call panicked", and
`internal/mcpserver/execution_test.go:482` asserts it.

## A correction to the orchestrator's suggestion

The suggestion sent to that session said the traceback from
`runtime/debug.Stack()` was safe to log. It is not: the traceback prints each
frame's argument words, and that session's review saw the bytes of an org UUID
in a test log. The merged code builds a frame list (function and file:line)
from `runtime.Callers` and `runtime.CallersFrames` instead. The row in
`dev/test-suite-audits/2026-12-14/FINDINGS.md` records the fix and this
correction.

## For the wave 6 case comparison of internal/mcpserver

Pull request 523 renamed `TestArgumentGuardModes` to
`TestArgumentGuardKeyCheck` and removed its "without the opt-in" subtest,
which asserted the key being echoed, the behaviour the pull request fixes.
The comparison will show one renamed test and one removed subtest. Both are
that session's change, made under its own review.

Full suite: not run since `36c52358`.
