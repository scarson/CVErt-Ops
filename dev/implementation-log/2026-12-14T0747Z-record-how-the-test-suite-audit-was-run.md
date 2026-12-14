# Record how the test-suite audit was run

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Method document | `docs/design/test-suite-audit-method.md` | How the audit half of the campaign was run with one orchestrator, five area owners and a second-model collaborator each: the actual sequence with times, what worked, eighteen things that did not with the fix for each, and an eight-step procedure for the next audit. Sam asked for it; the fix half is added when the campaign ends |
| Second checkpoint | `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-2.md` | State after the audit half: sessions and their assigned units, what is held and what releases it, the cross-area step that follows the removal of the corpus helper's `t.Setenv`, and a continuation prompt for the fix half |
| Campaign documents | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, `DECISIONS.md`, `FINDINGS.md`, `README.md` | Released files after the API contract PRs #332 and #333 merged; the two merged fix PRs (#343, #345) recorded; a corrected statement of what `go test -list` runs |
| `PLAN.md` | `PLAN.md` | One sentence removed: it said `web/src/views/FeedStatusView.vue` existed without a route, and PR #343 deleted that file |

No code or test changed.

## Key implementation decisions

- **The method document was reviewed by the collaborator before it was committed, and rewritten from the review.** The first draft described the intended procedure as the one followed. The review, made against session records and the campaign's own files, found the differences: children started before the rules were merged, one area ran measurements beyond the shared baseline, and the limit on concurrent Codex turns was exceeded in four intervals, one of them after it had been restored.
- **Evidence classes are named.** A finding about a test is suspected by inspection, confirmed by inspection, or demonstrated by a break; the document and the next audit's inventories say which.
- **The concurrency limit moves into the tool.** A group limit in `codex-collab` was commissioned from the toolsmith, because a reservation convention only works if every launcher follows it.

## Gotchas discovered

- **`go test -list` is not "runs nothing".** It starts every test binary, so package initialisation and `TestMain` run.
- **A retrospective written by the person who ran the work drifts toward the plan.** A reviewer with access to the records is what corrected it.

## Quality checks

- **Tests:** none run (documents only).
- **golangci-lint:** not run (no Go file changed).
- **Review:** the method document was read by the orchestrator's Astra collaborator (turn 3, finished normally); its findings are applied.
