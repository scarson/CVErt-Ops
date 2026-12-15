# Test-suite audit: PR #495 merged; every shared-transport site is fixed

**Date:** 2026-12-14, 22:13 UTC. **Commit:** documents only.

- `FINDINGS.md` section 4: PR #495 (`19522fbe`, merged 22:12 UTC), by the `api` session: the two MCP test helpers and one REST request in `internal/api/mcp_http_test.go` no longer send through the shared default HTTP transport, and the package has one helper that clones it (the orchestrator's first read found a second copy merged an hour earlier in PR #489).
- `DECISIONS.md` D15 (tests that share the default HTTP transport) gets its outcome: PRs #474, #480, #489 and #495 fixed every assigned site.

Checked by the orchestrator for PR #495: the code, the probe logs (250 of 300 handshakes connected before, 300 after), the MCP and delivery case comparisons (same), and green CI on head `436d0431`.

Full suite: not run since `36c52358`.
