# Record PRs #452, #453 and #455; the logger-swap defect

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | A new row in section 4 for the logger-swap defect (14 sites in 8 test files), with PR #455 fixing the first; PR #452 (nine copied transports replaced at 54 sites) and PR #453 (bulk CVE setup helpers, and what their timing showed) marked merged |
| Decisions | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | A logger on the API `Server`: not made by the campaign, taken by the session that owns the MCP work |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | PR #443 merged; six more files in the fan-out work's PR |
| Method notes | `docs/design/test-suite-audit-method.md` section 8 | Two notes: the defect found by asking why a test printed lines, and that the orchestrator's working tree is not `dev` |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** #453 (`00938fe5`, 15:12 UTC), #455 (`6b6a8c20`, 15:15 UTC), #452 (`b87ebd15`, 15:16 UTC). That makes sixty-one fix PRs.
- **The logger-swap defect.** A test that swaps the default logger by hand and restores only `slog` leaves the `log` package writing to the capture, so later default-logger lines of the test binary are discarded. For #455 the orchestrator counted the MCP server's lines in the session's logs: 0 in the pair run before, 79 after, 0 with the break, 237 in three race runs. The other 13 sites wait for a standard-library-only package from the `infra` session, whose design is approved and in plan review.
- **#452 was checked by a subagent that had not seen the PR's account,** because it deletes nine implementations and replaces 54 sites. It confirmed the counts and found one effect the PR did not mention (the URL named in a transport failure's error text), which no test asserts.
- **#453 saves no time and is merged anyway,** as new tested code with no callers. Adoption is decided per caller after the fan-out work merges.
- **A logger on `Server` is a production change,** so the campaign did not make it and declined the test-only route that makes `TestMCPHTTP` serial.

## Quality checks

- **Tests:** none run for this commit; documentation only. For the three PRs: case comparisons re-run on the sessions' logs (nine packages for #452 and the pair run for #455, each unchanged); break logs counted; each green CI run matched to its head commit.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
