# Rate-limit tests that do not depend on timing

**Date:** 2026-12-22

`TestAuthRateLimit_ExtractsIPFromHostPort` failed once in CI on a branch that does not touch it: the second request got 200 instead of 429.

- **Cause:** the test's limiter returned a token every 10 ms, so a pause of that length between the two requests let the second one through. `TestCheckAuthRateLimit_ReturnsErrorAfterBurst` and `TestCheckAuthRateLimit_MissingIPUsesUnknown` had the same limiter, and `TestIPRateLimiter_SeparateBucketsPerIP` one that refills in a second.
- **Proof:** with a 15 ms pause before the second request, the first three failed on every run; with a pause of 1.1 s the fourth did.
- **Fix:** the four tests refill one token an hour, as `TestAuthRateLimit_Returns429AfterBurst` does.
- **SCIM limiter tests:** the limiter's burst is its rate, so a slow refill is not possible there. `TestSCIMRateLimit_EnforcesLimit` and `TestSCIMRateLimit_PerOrg` now send requests until the first 429, at most 50. The second one also checks that the first org was limited at all.
- **Two tests now check what their comments say:** that the refusal is a 429, and that a request without an IP uses the bucket named `unknown`.

**Checks:** the limiter tests of `internal/api` pass with `-race -count=3`; `golangci-lint` reports 0 issues.
