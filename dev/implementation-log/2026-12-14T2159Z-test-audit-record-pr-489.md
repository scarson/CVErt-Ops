# Test-suite audit: PR #489 merged, SCIM and delivery tests off the shared transport

**Date:** 2026-12-14, 21:59 UTC. **Commit:** documents only.

`FINDINGS.md` section 4 records PR #489 (`770918eb`, merged 21:58 UTC), by the `api` session, under decision D15 in `DECISIONS.md` (fix the test sites that receive bodyless responses through the shared default HTTP transport in parallel tests):

- three `http.DefaultClient` uses in `internal/api/scim_groups_handler_test.go` go through the test server's own client;
- the delivery worker in `TestRotateAndReplay_RecoversChannel` (`internal/api/deliveries_test.go`) gets a client with its own transport. Astra's review of the plan found this site; a search for `http.DefaultClient` misses it, because the client is built with no transport and falls back to the default.

Checked by the orchestrator: the code, the four probe logs (113 of 500 and 61 of 500 failing before, none after), both case comparisons (same), and green CI on head `47373e1b`.

Other sessions' merges since the last record, none overlapping a campaign unit: PR #477 and PR #492 (`internal/apiclient` and `internal/api` check tests), PR #485 (MCP check tool, which released `internal/api/mcp_http_test.go`; the `api` session does its sites next).

Full suite: not run since `36c52358`.
