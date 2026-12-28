# Revise the CLI and MCP design to agree with the agent access plan

> **Date:** 2026-12-14
> **Commits:** `f7a95770`..`b5f5a4fa` on `docs/agent-access-design-revision`
> **Plan:** `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` (agent access decisions and delivery plan; its section 5 lists this design revision slice)

## What was built

| Feature | Files | Description |
|---|---|---|
| Design revised | `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` | Every decision of the plan's section 3 and every correction of its section 10 is applied in the section it concerns: identity is effective role and key scope, the current-state alert feed, the `cve-items` route, the MCP endpoint off by default and its rate accounting, the dependency pins, the character result budget with the continuation and minimum-result rules, the targeted advisory answer, `get_fix_status`, look-back and unsaved dry-runs, exit codes 10 and 11, pacing, `CVERT_CA_FILE`. Section 12 records each decision with its question; item 1 stays open with Sam. Section 13 points at the plan's delivery slices. The note under the title says the plan remains the authority. |
| PLAN.md §16.2 | `PLAN.md` | A short normative section, marked planned: the MCP endpoint (route, transport, stateless, API keys only, disabled by default, watch allow-list, rate accounting), the tool-list rule, the client rules from the plan's section 4, the `cvert` CLI, and the rule that both clients act only through the HTTP API with the caller's key. |
| PLAN.md §9 relisting | `PLAN.md` | "Listing a CVE again with no material change does not alert again" replaced with what the code does: the resolved event reopens at the same rule, CVE and material hash and is delivered when it is an unsuppressed fire in normal evaluation; an activation-scan or suspended-org reopen is not delivered. |

## Key implementation decisions

- **Behaviour on open pull requests is written as the contract.** The contract slices' problem types (`check_busy`, `check_time_limit`, `rate_limited`, `invalid_cursor`, `dry_run_busy`, `watchlist_item_exists`), the `cve-items` route, the computed `Retry-After` and the server version in `whoami` are stated as the design's contract, as the slice brief asked.
- **The fallback tool list when the identity lookup fails** (HTTP) or the startup `whoami` fails (stdio) is the read tools a watch-scoped viewer could call, so a server built without a known scope never offers a tool the key could not call. The design had said "read tools only", which would offer a watch key the rule tools.
- **Exit 9 counts as an operational failure for precedence over 11**: `--fail-on` speaks only for a run that answered every item.
- **`--allow-empty`** is the name given to the CLI flag that says an empty scanner input really means "no CVEs".
- **`input_coverage`** is the merged check output's field for the Trivy input coverage counts the plan's section 9 asks for.
- **The MCP item limit and the character budget are left as numbers for the MCP slice to set and test**; the design states the rules they must satisfy (below 500, below 50,000 characters, every compact answer fits).

## Gotchas discovered

- **The §9 reopen sentence was confirmed by reading, not by a test run.** `RecordAlertEvent` reopens with `WHERE alert_events.last_match_state = false RETURNING id`; `recordMatches` in `internal/alert/evaluator.go` fans out only when the returned ID is set and the write was not suppressed, and the activation path uses `RecordActivationAlertEvents`, which always suppresses. `TestResolvedEventReopensWhenCVEMatchesAgain`, `TestActivationScanReopensResolvedEventSilently` and `TestSuspendedOrg_RealtimeRecordsWithoutDelivery` cover the three outcomes. No test re-adds a removed watchlist CVE item specifically; the reopen path is the same one.
- **PLAN.md Appendix B still says a feed poller "sees each change exactly once"**, which current-state synchronisation contradicts. It is outside this slice's edits and the alert feed contract pull request does not touch PLAN.md; reported for the orchestrator.

## Follow-up after the plan merged

- After merging `dev` (plan merged as `0dcde7bb`; no conflicts), the design follows the client plan (`dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`) and the plan's revised sections 4 and 9: there is no guessed tool list when identity is unknown, a nil replace list is refused, the wait budget and deadline belong to one execution, the wrapper owns its `http.Client` and bounds and decodes bodies itself, the client plan's merged-result rules apply, three list routes gain `limit`, and the in-step test always runs. PLAN.md Appendix B's "exactly once" feed claim is corrected and §16.2 states the identity-failure and replace-list rules. This replaces the fallback-tool-list decision recorded above.
- Review round 1 fixes: the private-requirement attribution of `get_fix_status` removed; `PropagateRequestCancellation` set; `cve_ids` dropped from `get_advisory`; admin keys and effective roles in the tool list; date formats per parameter; passthrough from the wrapper's raw bytes; the merged feed filter wording; no pacing at a zero rate; exit 6 and 9 rules; the unsaved dry-run body built by the CLI; per-attempt charging; middleware and audit wording; 202 for notifications; four targeted-answer test cases; contract follow-ups before generation; section 12 reduced to questions with pointers to the delivery plan's section 3; batching, merging and wrapper tests pointed at the client plan.
- Review round 2 fixes: the inner-request checks split into those of every authenticated route (authentication, suspension, key scope), those of org routes only (membership, effective role, org rate limit) and `whoami`'s own handling, so an inner `/cves` request gains no check; the wrapper and generated-client test cases that had left the design's section 9.1 are listed in the client plan's wrapper "Tests" section, which no longer points back at the design; disconnect cancellation qualified to protocol 2026-07-28 and later; the pacing note points at section 7.8 for request counts; calendar dates (`YYYY-MM-DD`) told apart from timestamps in results.

## Quality checks

- Documentation only; no tests, builds or lint run.
- Full suite: not run since `36c52358`.
