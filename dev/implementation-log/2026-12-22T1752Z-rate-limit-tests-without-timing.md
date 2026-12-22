# Rate-limit tests that do not depend on timing

**Date:** 2026-12-22

`TestAuthRateLimit_ExtractsIPFromHostPort` failed once in CI on a branch that does not touch it: the second request got 200 instead of 429.

- **Cause:** the test's limiter returned a token every 10 ms, so a pause of that length between the two requests let the second one through. `TestCheckAuthRateLimit_ReturnsErrorAfterBurst` and `TestCheckAuthRateLimit_MissingIPUsesUnknown` had the same limiter, and `TestIPRateLimiter_SeparateBucketsPerIP` one that refills in a second.
- **Proof:** with a 15 ms pause before the second request, the first three failed on every run; with a pause of 1.1 s the fourth did.
- **Fix:** the four tests refill one token an hour, as `TestAuthRateLimit_Returns429AfterBurst` does.
- **SCIM limiter tests:** the limiter's burst is its configured rate, so `TestSCIMRateLimit_EnforcesLimit` and `TestSCIMRateLimit_PerOrg` lower the refill on the limiter before the first request, which creates the bucket. The first one now wants exactly 2 requests let through and 3 refused; the second one also checks that the first org is limited.
- **Two tests now check what their comments say:** that the refusal is a 429, and that a request without an IP uses the bucket named `unknown`.

**Checks:** the limiter tests of `internal/api` pass with `-race -count=3`; `golangci-lint` reports 0 issues.
