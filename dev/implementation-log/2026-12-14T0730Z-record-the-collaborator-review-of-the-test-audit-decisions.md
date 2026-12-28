# Record the collaborator review of the test-audit decisions

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none yet. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Decision log | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | The Astra collaborator's answer on six proposed production changes and the outcome of each: the candidate-cap field and the Linux-only `automemlimit` import are approved under Sam's condition, with the collaborator's conditions for the cap change as acceptance criteria; three are decided as no production change; one is left for Sam. The disagreement over how to count Sam's cap of eight agents is flagged at the top, and the four-turn Codex rule is withdrawn |
| Campaign rules | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 5 | Two Codex turns at once, reserved atomically with `mkdir` on a slot directory |
| Findings and timings | `dev/test-suite-audits/2026-12-14/FINDINGS.md`, `baseline-timings.md` | Three accounting corrections from the review: the slowdown after the cap tests is not counted twice, the SMTP dial timeout ranks ahead of making serial tests parallel, and the 117 s "no test running" in `internal/alert` is parent-test setup, not idle time |

No code or test changed.

## Key implementation decisions

- **A disagreement about a limit Sam set is resolved to the stricter reading until he rules.** The orchestrator counted a session that only waits for its Codex turn as not in flight; the collaborator counted it. Two turns at once cannot exceed what Sam wrote, so that is in force.
- **Slot reservation uses `mkdir`.** It fails if the directory exists, so two sessions cannot take the same slot, which `codex-collab list` followed by a start allowed.

## Gotchas discovered

- **A test seam can break code the default build never compiles.** The `keptingest` measurement tests call `candidateQuery` and name `candidateCap`. A signature change would pass the default suite and break the tagged build, so the cap PR must compile them with `go vet -tags keptingest` (which runs nothing).
- **A small cap is unsafe in an activation test.** Activation pages by 1,000 and discards the partial flag, so a cap of 2 would lose matches silently.

## Quality checks

- **Tests:** none run (documents only).
- **golangci-lint:** not run (no Go file changed).
- **Review:** the decisions in this commit are the output of the orchestrator's Astra turn 2 (`gpt-6.3-astra`, high effort, finished normally).
