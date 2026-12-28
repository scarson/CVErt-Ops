# Exported fixture client

**Date:** 2026-12-14
**Branch:** `claude/test-audit-fixture-client`
**Context:** test-suite audit of 2026-12-14, infra area. The orchestrator asked for this after PR #375. `internal/feed/epss/golden_test.go` carries its own transport, `withoutNVDAPIKey`, that strips the NVD `apiKey` header, because testutil's fixture client was unexported.

## What changed

- **`newFixtureClient` is renamed `NewFixtureClient`** (`internal/testutil/fixturetransport.go`), and its eight calls in `seedcorpus.go` follow. Its behaviour is unchanged. It rewrites requests for `originalBase` to the fixture server, refuses every other destination, and removes the `apiKey` and `Authorization` headers.
- **Its comment and the file's ABOUTME now name its outside users,** the golden tests in other packages.
- **No caller outside `internal/testutil` changes.** The store session owns `internal/feed/epss/golden_test.go` and can now replace `withoutNVDAPIKey` with `testutil.NewFixtureClient("https://services.nvd.nist.gov", srv)`.

## Tests

The new file `internal/testutil/fixtureclient_test.go` (`package testutil_test`) tests the exported name as another package sees it:
- `TestNewFixtureClient_RewritesAndDropsCredentials`: a request to the NVD base URL, carrying `apiKey` and `Authorization`, reaches the fixture server at the same path and query, with neither header.
- `TestNewFixtureClient_RefusesOtherDestinations`: a request for another host fails, and the fixture server is not reached.

## Quality checks

- Red: BUILD_FAIL (`20261214T104944Z-infra-fc-red.jsonl`).
- Green: the two tests, the two existing `fixtureTransport` tests and `TestGoldenPatch_NVDInParallelTest`, 10 cases with subtests (`20261214T105007Z-infra-fc-green.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- Logs are under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`. A break test follows this commit.
