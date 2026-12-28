# Plan review checkpoint: 2026-12-14-alert-fanout-recorded-on-event-plan

Plan: `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`
Run started: 2026-12-14. Status: **finalized**, TERMINATED-FOR-EXECUTION after 5 rounds, with 5 verify-first flags annotated in place.
Baseline: about 420 lines at round 1 start, 10 tasks, 10 per-task verification blocks. After the round-2 repairs: 764 lines, still 10 tasks.

**Reviewer plan**
- Independent rounds use codex gpt-6.3-astra at high reasoning effort, in one persistent codex session.
- Sam's instruction for this plan (2026-12-14): **at least 3 and at most 4 codex rounds**, because round 1 raised 20 findings. It overrides the skill's terminating-cold-read preference and the earlier "up to 3".
- The plan is on named surfaces (concurrency, data integrity, crash recovery), so the cross-model round is REQUIRED. Codex meets that requirement.
- Codex session: `01a27349-31e4-7e61-9855-cf072686c021`.

## Round table

| Round | Reviewer | Raised | Fixed | Rejected (state) | Notes |
|---|---|---|---|---|---|
| 1 | self-review (Opus 5.5) | 8 | 8 | 0 | See note A |
| 2 | independent, codex gpt-6.3-astra high, cold (codex round 1) | 20 | 20 | 0 | See note B |
| 3 | independent, codex gpt-6.3-astra high, persistent (codex round 2) | 14 | 14 | 0 | See note C |
| 4 | independent, codex gpt-6.3-astra high, persistent (codex round 3) | 9 | 9 (by targeted rewrite) | 0 | See notes D and E |
| 5 | independent, codex gpt-6.3-astra high, persistent (codex round 4, Sam's last), bounded check | 7 | 7 (not re-reviewed) | 0 | See note F |

Note A, round 1 fixes:
- a Task 1 fixture path that went stale after Task 3;
- the Task 3 nullable payload type;
- a Task 5 rollback trigger that raised for both claims;
- the Task 5 hold mechanisms;
- a wrong Task 7 binding premise;
- three Task 9 sequences made deterministic.

Note B, round 2 findings (codex round 1). Several came with probes against PostgreSQL 18.4 and sqlc v1.30.
- Blockers:
  - a page reopen violated the CHECK;
  - the claim query failed sqlc;
  - the once-only trigger rolled back with the transaction;
  - the suppressed-reopen wait was impossible;
  - the late mock lookup broke the rename test.
- The rest:
  - a direct mock field read;
  - red-first claims that were false (now characterization tests with mutations, and the recovery tests moved into Task 8);
  - two waiters versus one;
  - the overlap recipe;
  - the claim-first sequence;
  - the rename delivery assertions and the identification of rows;
  - the snapshot test not separating candidate-time content from a later read;
  - the inverted-transaction-order test;
  - a bound test that depended on timing;
  - the late-append fixture;
  - recovery failure observability;
  - `feed_seq` in raw fixtures;
  - mutation restore safety;
  - Task 8's single green commit;
  - the upgrade note.

Note C, round 3 (codex round 2):
- Verdicts on the round-2 repairs: 14 fixed, 6 partly fixed (#7, #8, #11, #13, #15, #16).
- New findings:
  - three mutations that could not fail: the stale-fire mutation, the fired-ID mutation (invalid SQL) and the resolved-scan mutation (masked by the claim);
  - recovery fixtures that never aged their events;
  - the late-append window depended on clock order;
  - the bound test compared readings across transactions;
  - the two-waiter helper polled through a role that cannot see the waiters;
  - connection allocation for the inverted-order test;
  - that test's characterization assumed ordered fire times, so it is now a deliberate tie and red first;
  - the rename follow-up's initial delivery;
  - a short-page test that was already green;
  - the Task 3 TDD sequencing;
  - the fallback-recovery worker construction;
  - stale dispatcher comments.

Note D, round 4 (codex round 3):
- Verdicts: of the 14 round-3 repairs, 11 fixed and 3 partly fixed (R2-4, R2-5, R2-11). Of the earlier partly-fixed round-2 repairs, 4 fixed and 2 partly fixed (R1-7, R1-15).
- Findings: 4 major, 5 minor:
  1. the sequence-gated trigger lacks a grant for the application role;
  2. the late-append fixture covers one side of the design's boundary only;
  3. the rename follow-up's stored-payload assertion breaks under the real dispatcher;
  4. the supersession fixtures need a creation order;
  5. the page characterization has no mutation;
  6. the suspended-fallback test ages only one event;
  7. the short-page red run needs a page-size seam in Task 8;
  8. the debounce test's assertion depends on timing;
  9. stale recovery docs remain (a store comment, NOTIFY-26, the fan-out checklist).
- The fixes are **held** on the coordinator's instruction (2026-12-14, Sam offline): for an in-between result, report and wait for a decision. None of the findings contradicts the design.

Note E, breaker decision (2026-12-14):
- **Who decided.** The coordinator session `local_8ebba107-944d-4e12-920a-8206da546f6b` decided for Sam, who was offline and had left the call to it. It first asked codex gpt-6.3-astra (high) for an independent opinion on the plan at `56428be6`.
- **The options.** The runner's view was (a): fix in place and run round 4. The coordinator chose **(c): a targeted rewrite of the patched sections, then round 4, then implementation.**
- **Why (c):**
  - The deciding point was two cross-task handoffs that a fresh implementer following the plan literally would get wrong:
    - Task 8 switched Task 7's rename test to the real dispatcher, which claims the payload Task 7 still asserted;
    - Task 9's red runs needed seams that Task 8's code did not have.
  - The late-append test had been partly fixed twice and still covered half the design's boundary.
  - Five of the nine findings sat in mechanisms added by repairs, and the plateau trigger had fired.
  - Cutting scope (b) would drop coverage the design requires.
- **What was rewritten, from the design:**
  - Task 4's supersession tests, as ordered scenarios: setup, precondition, operation, expected result, mutation;
  - one rename fixture shared by Task 7 (stored-payload assertions) and Task 8 (separate delivery tests);
  - the late-append boundary test, on a fixed synthetic timeline covering both sides of the boundary;
  - the Task 8 seams for page size, bound source and page source, and Task 9's order: red run, traversal, state assertions.
- **Fixed in place:** findings 1 (the sequence grant), 6 (age both events), 8 (the debounce interval) and 9 (the three stale docs).
- **Left unchanged:** the production SQL, the transaction algorithm, the other concurrency recipes and the unaffected tests.
- **Round 4.** It is Sam's last codex round, run as a bounded check. Its concrete corrections are fixed without a further round. Anything that depends on the implementation is carried into execution as verify-first notes.

Note F, round 5 (codex round 4), a bounded check:
- Verdicts on the round-3 findings: 8 fixed, 1 partly fixed (#4).
- Findings: 7, all concrete corrections, none of them verify-first:
  1. a description change does not change `material_hash`, so the Task 4 fixtures now vary CVSS v3;
  2. the rename fixture's watchlist sequence was unspecified, so the canonical event could be resolved by accident;
  3. the non-match variant needs watchlist removal, because the promotion's `kevPatch` restores KEV;
  4. two rename-delivery subtests were already green, so they are now characterization;
  5. the skipped-CVE case protected no payload of its own;
  6. equal timestamps made the traversal order random;
  7. a state assertion on an inactive traversal's bound.
- All seven were fixed without another round, on the coordinator's instruction. The repaired spans carry five verify-first annotations:
  - the Task 4 fixture hashes;
  - Task 4 scenario 6(a);
  - the rename fixture states;
  - the rename-delivery labels;
  - the Task 9 bound assertions.

## Completion summary

**Terminal:** TERMINATED-FOR-EXECUTION after 5 rounds, with 5 verify-first flags. The plan is partly verified, not certified clean. Each flagged span is verify-before-build, and a defect execution finds there goes back to the plan's owner as a finding.

**Rounds:** 1 self-review (8 findings), then codex rounds of 20, 14, 9 and 7. Every finding was fixed and none rejected. The cross-model requirement for the named surfaces was met by codex.

**Observations for memory:**
- Most of the defects were in test recipes, not production SQL. The production statements were settled by codex's PostgreSQL and sqlc probes in round 2 and did not change afterwards.
- Repair waves kept adding mechanisms (seams, fixture orders, gates), and those mechanisms drew the next round's findings.
- What broke the cycle was the coordinator's targeted rewrite of the patched sections from the design, which removed two cross-task contradictions.
- Lesson: when a test moves from one task to another, or a later task changes a fixture an earlier task asserts on, write the shared fixture once and give each task its own assertions.

Notes: the pitfalls docs are `dev/implementation-pitfalls.md` and `dev/testing-pitfalls.md`, this project's equivalents of `docs/pitfalls/*`. The round-2 repair wave had more than ten findings. Its whole-diff re-read is done by codex round 2, a dispatched fresh context, after the runner's sweep for superseded claims, which fixed one stale claim at the raw SQL fallback rule.

## Independent rounds: breaker evidence

- **Round 2 (independent ordinal 1):**
  - repairs reviewed: none (first independent round);
  - findings: 20, none in the review's own records;
  - concentration: Task 5 (6), Task 8 (5), Task 9 (3), Task 3 (2), Task 7 (1), Task 1 (1), rules (1), Task 10 (1);
  - breaker: not applicable, because this is the opening independent round.
- **Round 3 (independent ordinal 2):**
  - repairs reviewed: 20; judged defective (partly fixed): 6, which is 30% and under the one-third repair-recursion threshold;
  - findings: 14, none in the review's own records;
  - concentration: Task 8 (8), Task 4 (2), Task 5 (2), Task 9 (1), Task 3 (1);
  - breaker evaluation:
    - plateau: 14 is at least half of 20, so this is one stalled round, and the trigger needs two in a row;
    - repair recursion: not met;
    - self-reference: not met;
    - backstop: not met.

    No trigger fires. Sam's minimum of 3 codex rounds requires round 4 (codex round 3).
- **Round 4 (independent ordinal 3):**
  - repairs reviewed: 14 plus 6 re-checked; judged defective: 3 of 14, which is 21% and under one third;
  - findings: 9, none in the review's own records;
  - concentration: Task 8 (4), Task 4 (2), Task 5 (1), Task 7 (1), Task 9 (1). Five of the nine (#1, #2, #3, #6, #7) sit in mechanisms added by earlier repairs;
  - breaker evaluation:
    - **plateau fires**: rounds 3 and 4 each raised at least half the previous round's count (14 ≥ 10, 9 ≥ 7);
    - repair recursion: not met;
    - self-reference: not met;
    - backstop: not met.

  The decision belongs to the coordinator, who holds it for Sam tonight (see note D). The options are to continue to round 4 (Sam's maximum), to terminate for execution with verify-first annotations, or to rewrite the affected sections.
- Growth since the baseline: about 420 to 798 lines, with the same 10 tasks. Findings pool in Task 8, which holds the recovery tests moved there in round 2. Watch it for specification drift.
