# Exported fixture client PR review, round 1

**Date:** 2026-12-14
**Branch:** `claude/test-audit-fixture-client` (PR #420)
**Context:** test-suite audit of 2026-12-14, infra area. This follow-up exports `testutil`'s fixture client.

## What changed

Round 1 of the PR review (Astra, `codex-collab` session `cvert-testaudit-infra`, turn 27) gave the verdict "Mergeable" and raised four points. All four are applied:

- **`TestNewFixtureClient_RefusesOtherDestinations` targets a second, reachable local server.** It requires the fixture client's own refusal error, and that neither server receives the request. Before, it requested `example.invalid`, which fails at DNS. A client that passed other hosts through would have passed that test.
- **The positive test checks `Authorization` with `Values`.** A header that is present but empty now also fails.
- **`NewFixtureClient`'s comment now states exactly what it removes:** the NVD `apiKey` and GHSA `Authorization` headers. A credential in any other header, such as a generic adapter's configured header, still reaches the local fixture server.
- **The handoff qualifies two claims:**
  - #401's shipped banner is on #418's branch, so it lands when #418 merges.
  - "CI green" holds only from #377 on, because #339, #346 and #353 merged before CI ran for PRs to `dev`.

The PR body's case-diff explanation is corrected too. #401 and #404 merged before the unit-7 after-run, but after the unit-7 branch was cut.

## Quality checks

- The two tests pass: 2 cases (`20261214T105635Z-infra-fc-r1.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
