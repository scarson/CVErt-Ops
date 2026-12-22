# Rate-limit tests that do not depend on timing

**Date:** 2026-12-22

`TestAuthRateLimit_ExtractsIPFromHostPort` failed once in CI on a branch that does not touch it: the second request got 200 instead of 429.

- **Cause:** the test's limiter returned a token every 10 ms, so a pause of that length between the two requests let the second one through. `TestCheckAuthRateLimit_ReturnsErrorAfterBurst` and `TestCheckAuthRateLimit_MissingIPUsesUnknown` had the same limiter.
- **Proof:** with a 15 ms pause before the second request, all three failed on every run. With one token an hour they pass, with the pause and without it.
- **Fix:** the three tests refill one token an hour, as `TestAuthRateLimit_Returns429AfterBurst` does. No expectation changed.

**Checks:** `go test ./internal/api -run RateLimit -count=20` passes.
