# Alert fan-out design approved and handoff written

## What was done

- Revised the alert fan-out design (`dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`) against its two prerequisites: atomic alert event recording (scarson/CVErt-Ops#320) and suspension decided at the event write (branch `claude/suspension-at-event-write`).
- Ran three codex gpt-6.3-astra rounds on the revision (six in all, counting the original design's three), then an editorial pass: Opus editor, codex verifier, 5 hunks rewritten, 1 reverted (commit 8996ee50).
- Sam approved the editorial-pass output on 2026-12-14.
- Wrote `docs/handoffs/2026-12-14-alert-fanout-implementation-handoff.md`: state of PR 1 and PR 2, the priority queue for PR 3, seams, guardrails and a continuation prompt.

## Decisions

- **Scope cut on resolution.** Resolution leaves an event's `fanout_payload`. Recovery and retention treat a payload as owed only while its event is open. Two review rounds showed that making resolution observe which events it resolves (by `feed_seq`) left new stale-resolution cases open, so that mechanism was dropped under Sam's convergence rule. The stale-resolution race is pre-existing and listed for its own design.
- **Supersession requires the firing row to be at the CVE's current hash.** This keeps a stale fire from retiring a newer fire's payload when a third version is current.
- **Two claim modes.** The evaluator's own fan-out claims a resolved event's leftover payload; recovery's claim (`onlyIfOpen`) requires an open event.

## Pending

The editorial pass reported two wording corrections. They are step 3 of the handoff's priority queue: apply them before implementation, and tell Sam they were made after his approval.

## Quality checks

Docs only; no code changed. Full suite: not run on this branch (no code).
