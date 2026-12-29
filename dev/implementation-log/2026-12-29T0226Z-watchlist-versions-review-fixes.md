# Versions on watchlist items: fixes from the review

## What was fixed

A codex review of the first slice (pull request 643) found these. Each fix has a test that failed before it.

- **CNA package URL and versions** are inputs of `match_inputs_hash`. Before, a CNA that added a package URL to its record changed what the version check lists and moved neither hash, so no rule was evaluated. Every CVE that has a CNA package URL is evaluated once more, at its next merge.
- **EPSS-only rules with watchlists** are also evaluated against the CVEs that the batch path selects. Before, a corrected package range did not reach them while the score stayed. This was so for items without a version too.
- **A list replaced between two statements** of one decision could hide a package that was on it before and after. Evaluation, digests and event listings read in one snapshot. A digest run is therefore two transactions, a snapshot for the reads and one for the claim and the writes, one after the other so that it never needs two connections. Its scope and its count of deleted watchlists are from the same snapshot as its CVEs. The write of an event holds a share lock on the rule's watchlists.
- **The job's time limit** reached while a rule's candidates are read ends the run as it does elsewhere: the position is stored and the next run goes on. A failed read of one rule's candidates counts as that rule's failure and no longer ends the run.
- **Changes of a list** are worked out for each rule and only for its own lists. Before, every run first did so for the changed lists of every organization, so one list could use up the time of all rules. A read that uses up the run's slice leaves the rule to the next run.
- **Upgrades:** the guide says to stop earlier processes before migration 83.
- **Memory and time:** evaluation, digests and list changes keep the IDs of the matching CVEs only, page by page. A list of 10,000 versions of one package could take gigabytes. The rows of a package are grouped once for all its versions.
- **A rejected CVE's event** names no item with a version.
- **Migration 000083** down deletes the items with a version also for a table owner who is subject to row-level security, and both directions can run again after an interruption.
- **Control characters** in the name of a package with a version are refused, as the check refuses them.

## Not changed

An item and the check can differ for a package name with a non-ASCII upper-case letter that the database's locale does not know, because PostgreSQL folds the one and Go the other. No package registry concerned is known to use such names. PLAN.md §9.2 states it.

## Quality checks

Targeted tests of `internal/alert`, `internal/store`, `internal/check`, `internal/merge`, `internal/api`, `internal/notify`, `internal/apiclient`, `cmd/cvert` and `migrations` pass. The full suite runs in CI.
