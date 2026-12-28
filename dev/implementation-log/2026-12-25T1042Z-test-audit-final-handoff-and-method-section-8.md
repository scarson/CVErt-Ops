# Test-suite audit: final handoff and the method document's closing section

Written after 10:42 UTC on 2026-12-25 by the campaign orchestrator.

- `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff-9.md`: the
  campaign's final handoff. State at 10:42 UTC, what shipped since the eighth
  handoff, what waits on Sam, three small record-keeping items that were not
  done, what is deferred, and a continuation prompt.
- `docs/design/test-suite-audit-method.md` section 8 ("The fix half"): a
  summary written at the end (what the fix half produced, what was not
  measured, how the merge queue and the checks went, what to change next
  time) above the notes collected as things happened, and six more notes from
  2026-12-22 and 2026-12-25.

Headline figures in section 8, with their limits stated there: 85 fix pull
requests; the package times of the full suite summed to 817 s for 6,989 cases
at the baseline of 2026-12-14 and to 342 s for 10,958 cases in the final run
on dev `8cc57416`. The two runs are not like for like.

Full suite: passed at `8cc57416` (10,947 of 10,958 cases pass, 11 skip, on the Windows host with `-p 2`); `dev` has moved since and was not re-run.
