# Test-suite audit: the shared-transport decision and a defect in 500 bodies

**Date:** 2026-12-14, committed at 20:53 UTC (the file name and an earlier version of this line said 20:58, which was ahead of the clock). **Commit:** documents only.

- `DECISIONS.md`, new entry D15 (tests that share the default HTTP transport): the flaky `reroute` test's cause is reproduced (PR #470, in CI at the time of writing). The other sites where a parallel test receives a bodyless response through `http.DefaultTransport` are assigned to their owners (`infra`, `api`, `store-data`); `NewURLRewriteTransport`'s callers are left alone because their handlers write bodies.
- `DECISIONS.md`, top section, new entry for Sam: a 500 response carries the internal error text on any route whose handler returns a plain error, and a null byte in a CVE ID causes one. Found by the `api` session; the mechanism was confirmed by reading `internal/api/cves.go` and `internal/api/openapi_spec.go` on `dev`. Not fixed: the fixes have choices that are Sam's.
- `FINDINGS.md`: the `reroute` row gets the reproduction rates; section 7 gets the 500-body defect; the API-U6f row notes one unasserted `ERROR` line its review saw.

Full suite: not run since `36c52358`.
