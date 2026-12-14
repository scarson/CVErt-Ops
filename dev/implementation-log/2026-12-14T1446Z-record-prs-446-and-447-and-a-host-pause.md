# Record PRs #446 and #447; a pause of the host

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | PR #446 (one golden fixture server per feed, used by the corpus seeding) and PR #447 (the `reroute` test transport) marked merged, with what each closes; the caller conversions assigned |
| Method notes | `docs/design/test-suite-audit-method.md` section 8 | Two notes: tests that cannot fail written during the campaign and caught in review; a pause of the host that nothing announced |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #446 (`e3d9d54d`, 12:15 UTC) and #447 (`d51eb130`, 14:45 UTC). That makes fifty-seven fix PRs.
- **For #446 the orchestrator compared the seeded corpus itself:** the 55 per-table digest lines of the session's before and after logs are identical (71 CVEs, 166 source rows, 567 package ranges, 551 CPE rows).
- **The host was paused from about 12:27 to 14:45 UTC.** PR #447's CI run finished at 12:26:40 and was reported at 14:45. On resuming, the orchestrator read the clock, the open PRs and the linked sessions' states, and checked that Docker answers, before merging. No PR changed and nothing merged in the gap. The `store-data` session was told that a timing spanning the gap is void.
- **Both conversions go to the `store-data` session** with the three behaviour differences the `infra` session found in the nine copied transports stated as checks to make per copy.

## Quality checks

- **Tests:** none run for this commit; documentation only. For the two PRs: break logs counted (five and four, each red), each green CI run matched to its head commit.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
