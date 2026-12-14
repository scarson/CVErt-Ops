# Add the API findings and the overnight decisions

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none yet. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Consolidated findings, second version | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Adds the `internal/api` rows: the 101 s serial phase, the four `SeedCorpus` tests that hold 79 s of it, the extra containers, 17 tests that pass with their named behaviour broken, the duplicated builders and request helpers, and one list of `internal/testutil` helper requests across both inventories |
| Decision log | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Sam's standing instruction to decide without him overnight; his conditional approval of two production changes (pending Astra); three tests that assert only their own fake, decided: rerun against the real store; missing coverage, decided: nine direct store tests now, the rest later; the Codex queue rule |
| Campaign rules | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` sections 3 and 5 | The 19 `internal/api` test files held by the API contract work; up to four campaign Codex turns at once when the owning session waits idle |

No code or test changed.

## Key implementation decisions

- **The Codex limit counts agents in flight, not sessions that exist.** A session that only waits for its own Codex turn is not counted, which allows four turns at once with six Claude sessions inside the cap of eight.
- **Helper requests are named by what they do.** The two inventories numbered them differently (the SMTP sink is the third request in one and the fourth in the other), so the consolidated list drops the numbers.

## Gotchas discovered

- **A mean of tests in flight hides a serial phase.** `internal/api` averaged 6.05 tests in flight over the run, which reads as parallel. It is a 101 s phase with at most two tests in flight followed by a 36 s phase at about 24.
- **A rule change sent to three of five sessions is not sent.** Two sessions kept the old two-turn Codex limit until they were told separately.

## Quality checks

- **Tests:** none run (documents only).
- **golangci-lint:** not run (no Go file changed).
