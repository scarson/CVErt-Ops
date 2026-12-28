# Fixture transport test: the caller's headers are unchanged

**Date:** 2026-12-14
**Branch:** `claude/test-audit-fixture-clone-check`
**Context:** test-suite audit of 2026-12-14, infra area. The `store-data` session asked for this change. Its branch `claude/feed-golden-fixture-client` moves the EPSS golden test onto `NewFixtureClient` and removes the EPSS package's own credential-stripping transport and its test, which checked that the caller's `apiKey` stayed exactly `"synthetic-key"`. That session's Astra review found that `testutil`'s test checked less.

## What changed

`TestFixtureTransport_DropsCredentialHeaders` (`internal/testutil/fixturetransport_test.go`) checked that the caller's `apiKey` and `Authorization` headers were still non-empty after `RoundTrip`. A transport that overwrote them with another value instead of working on a clone would have passed. The test now requires each header to hold exactly the one value the caller set.

The other half of the test is unchanged: the fixture server receives neither header. `fixtureclient_test.go` covers the same removal through `NewFixtureClient`.

## Quality checks

- **Break:** with `RoundTrip` setting both headers to `"overwritten"` on the caller's request before cloning, the test fails on both headers (`20261214T113717Z-infra-clone-break.jsonl`). The old non-empty check would have passed.
- **Green:** 1 case (`20261214T113725Z-infra-clone-green.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
