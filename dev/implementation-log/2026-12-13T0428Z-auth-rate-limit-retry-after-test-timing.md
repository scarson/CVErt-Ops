# Auth rate limit Retry-After test timing

> **Date:** 2026-12-13
> **Branch:** `claude/webhook-secret-encryption-a13adf`
> **Plan:** none; found while running `internal/api` for the webhook signing secret encryption

## What was built

| Change | File | Description |
|---|---|---|
| Test limiter rate | `internal/api/ratelimit_test.go` | `TestAuthRateLimit_RetryAfterHeader` builds its limiter with `rate.Every(time.Hour)` in place of `rate.Limit(100)`. |

## Key decisions

- The test needs the second request to find the one-token bucket empty. At 100 tokens a second the bucket refills in 10 ms, so on a loaded machine the second request was allowed (`got status 200, want 429`). One token an hour keeps the bucket empty for the test's whole run. The production limiter is unchanged.

## Quality checks

- Failed once in the full `internal/api` run of the webhook signing secret change (2026-12-13), passed when run alone; after the change `go test ./internal/api/... ./cmd/cvert-ops/... -count=1 -timeout=600s` passed.
