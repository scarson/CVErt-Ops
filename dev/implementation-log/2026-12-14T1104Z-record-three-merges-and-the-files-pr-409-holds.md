# Record PRs #416, #418 and #420; the test files PR #409 holds

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | PR #416 (three lockout tests on the real store), PR #418 (mock identity provider options and a Google preset) and PR #420 (exported fixture client) marked merged; the CI unit's PR #423 noted as in review |
| Lockout defect record | `dev/test-suite-audits/2026-12-14/DECISIONS.md`, top section | Added: the unique index on `users.email` is case-sensitive, so two accounts that differ only by case can both register, which two of the three fix options must account for |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | New entry for PR #409 (device-bound browser sessions, not campaign work): the 28 existing `internal/api` test files and nine others it changes, and which campaign units wait for it |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #416 (`def343d5`, 10:58 UTC), #418 (`28d35a1f`, 10:58 UTC), #420 (`a8cfe5a4`, 11:03 UTC). For each: the code diff read, the break logs counted (three, seven and two, each red), and the green CI run matched to the head commit. That makes forty-four fix PRs.
- **PR #409's hold was found late.** Its owner has not been in contact with the campaign, and it changes `internal/api/testserver_test.go`, where the campaign's test-server helpers live. The `api` session's Astra review found three of the files; the orchestrator read the full list from the PR at 11:03 UTC and sent it to the `api` session. The request-helper adoption in `groups_test.go` is outside the list and goes ahead; the two assertion-hygiene units and the Google mock callers in two listed files wait.
- **The exported fixture client does not cover the eight copied redirect transports** in the adapter tests: it serves one upstream base and refuses everything else. The `store-data` session was asked whether that is enough before a general transport is requested.

## Quality checks

- **Tests:** none run for this commit; documentation only.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
