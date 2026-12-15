# Test-suite audit: PR #482 merged, the 500-body and null-byte fix

**Date:** 2026-12-14, 21:33 UTC. **Commit:** documents only.

- `DECISIONS.md`, top section: the security defect (a 500 response carried the internal error text; a null byte in a CVE ID caused one) is fixed in PR #482, merged at 21:32 UTC as `27ad21d3`, on Sam's ruling. The entry says what the fix does, what the `alert-notify` session established first, what Astra's review answered, what the orchestrator checked, and what is not covered (a null byte inside a JSON body).
- `FINDINGS.md` section 7: the row is marked fixed.
- Assigned next: the `api` session strengthens `TestNullByte_CVEEndpoint`, unless the route test PR #482 added already asserts the same thing; and it adds one more shared-transport site, `TestRotateAndReplay_RecoversChannel` in `internal/api/deliveries_test.go`, to its SCIM transport unit.

Full suite: not run since `36c52358`.
