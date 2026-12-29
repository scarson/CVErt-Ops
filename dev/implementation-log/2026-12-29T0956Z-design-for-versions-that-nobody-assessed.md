# Design for versions on release lines that nobody assessed

## What was done

Documents only: the design (`dev/plans/2026-12-29-unassessed-version-lines-design.md`), a handoff for the build (`docs/handoffs/2026-12-29-unassessed-version-lines-handoff.md`), and two deferred items (`dev/deferred-features.md` sections 22, support dates, and 23, CPE items).

## Decisions

- **An advisory's own text is the signal.** `defaultStatus` and the shape of the ranges were measured and do not help. Support dates help for some products and are deferred.
- **The statement is stored on package rows, not on the CVE,** so that it reaches only the packages its advisory lists.
- Sam approved the alert volume, and left support dates and CPE items for later, on 2026-12-29.

## Quality checks

Two independent reviews of the design. The changes after the second were not reviewed again. No code changed, and no tests were run.
