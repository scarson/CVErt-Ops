# Test-suite audit: observation on the MCP tool panic handling of PR 521

Written at 03:30 UTC on 2026-12-15 by the campaign orchestrator.

Pull request 521 (shared execution for the MCP server, from the agent-access
work) merged to dev at 03:30:21 UTC as `e77ad14b`, by that session's report.
Reading its panic handling on dev, not running it:
`internal/mcpserver/catalog.go:349` and `internal/mcpserver/writerun.go:79`
recover a tool handler's panic with `if recover() != nil`, answer a fixed
internal error and write the usual access record. The panic's value and stack
are discarded, so no record says where the panic happened.

The observation is in `dev/test-suite-audits/2026-12-14/FINDINGS.md` (last
row) and was sent to the agent-access session, which owns the code. This
campaign changes nothing for it.

`internal/mcpserver` stays on the list of packages to check on dev in wave 6.

Full suite: not run since `36c52358`.
