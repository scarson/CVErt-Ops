# Test-suite audit: PR #470 merged, Sam's ruling on the 500-body defect, a lint rule

**Date:** 2026-12-14, 20:59 UTC. **Commit:** documents only.

- `FINDINGS.md` section 4: the flaky `reroute` test's fix, PR #470, merged at 20:58 UTC as `5d520ac8`. The orchestrator read the Linux reproduction logs and the nine case comparisons, and matched green CI to head `06d71fd9`.
- `DECISIONS.md`, top section: Sam approved the fix for the 500-body and null-byte defect (strip `errors[]` from 5xx responses, log the text with the request ID, refuse a null byte in a path or query parameter with 400). It is assigned to the `alert-notify` session as a separate product PR.
- `DECISIONS.md` D16: a lint rule against hand-made default-logger swaps in test files is approved and assigned to the `infra` session, with the fixture transport's private clone as a separate PR before it.
- `CAMPAIGN.md` section 3: PR #462 merged at 20:55 UTC and its files are released.
- Corrections: three times written ahead of the clock in the previous commit (when the defect was found, when Sam ruled, and the date line of the previous log entry) are replaced by bounds read from GitHub's timestamps.

Full suite: not run since `36c52358`.
