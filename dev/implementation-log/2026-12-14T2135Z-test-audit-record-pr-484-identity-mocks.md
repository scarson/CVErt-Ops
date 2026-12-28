# Test-suite audit: PR #484 merged, identity mocks on one shared key

**Date:** 2026-12-14, 21:35 UTC. **Commit:** documents only.

`FINDINGS.md` section 3 records PR #484 (`5fed0ddb`, merged 21:34 UTC), by the `api` session: the package's own Google fake is deleted and all 22 generic `NewMockOIDC` calls share the one test key, so identity-mock RSA key generations in an `internal/api` run go from 48 to 1. Wall time is unchanged within noise.

The orchestrator's condition for the issuer tests found an older gap: no test covered the ID token's issuer check in either verifier. The PR adds a test for each, with a control.

Checked by the orchestrator: the diff and both new tests, 22 replacements with no test removed, the case comparison (6 added, none removed), that each issuer break fails only its own new test, and green CI on head `ba376067`.

Full suite: not run since `36c52358`.
