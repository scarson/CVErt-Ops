# Test-suite audit: the fan-out work merged; held units released with a limit

Written at 21:12 UTC on 2026-12-22 by the campaign orchestrator.

## What was observed (21:11 UTC on 2026-12-22)

- No campaign activity since 03:48 UTC on 2026-12-15. The unit-test session of
  another repository reported that its campaign stopped at a usage limit on
  2026-12-15 and resumed on 2026-12-22.
- The fan-out work merged to dev as pull request 540 at 16:23:15 UTC on
  2026-12-22, merge commit `31e69d57`. No merge line from that session reached
  this one. This is the event the campaign waited on (handoff-7, "Waiting on
  the fan-out PR").
- 36 pull requests merged to dev on 2026-12-22 (numbers 526, 529 to 538,
  540 to 561, 563, 564 and 567), from sessions this campaign does not know.
  The messages to the child sessions say "about 45", which is too high. Several changed tests or fixed
  things the campaign had recorded. Read from titles only, not verified:
  536 (account emails compared without letter case, which is the lockout
  defect at the top of `DECISIONS.md`), 546 (a To header on every email, a
  recorded finding), 557 (rate-limit test timing), 561 (tests kept off freed
  ports and the shared HTTP transport, the subject of decision D15).
- Seven pull requests to dev were open: 108 (old, unrelated), 539, 562, 565,
  566, 568, 569; pull request 570 opened at 21:11:37 UTC. Pull requests 565
  and 566 change formerly held test files in `internal/store`,
  `internal/notify` and `internal/alert`.
- The five child sessions were not running; none is archived.

## Decision, made without asking Sam (his standing instruction)

Release the three sessions with held work, as handoff-7 says, with one limit:
the rule of `CAMPAIGN.md` section 3 applies, so a unit starts only when no
open pull request changes its files, and the rest stays held on the named
pull request. Each session rebases onto `origin/dev`, re-checks every unit
against the code as it is, and drops a unit whose problem is already fixed.
The candidate-cap change (decision D11) stops and reports if the decision no
longer fits the code after pull requests 540 and 552.

Why not hold everything until the other work stops: the brief says to finish
branches, and the amount of other work in flight gives no sign of ending.
Why not release without the limit: two writers on one file is what the
campaign's file rule exists to prevent.

Messages sent at about 21:12 UTC to `ta-infra` (two bullets for
`dev/testing-pitfalls.md`, after reading what pull request 561 already wrote
there), `ta-alert-notify` (candidate-cap change, then held units) and
`ta-store-data` (held store test files). `ta-api` and `ta-web` got no message:
neither has work.

## An error in those messages

The messages say "about 21:15", "about 21:16" and "about 21:17 UTC", and give
the open pull request list as read "at 21:14 UTC". Those times were written
ahead of the clock. The list was read at 21:11 UTC and the messages were sent
by 21:12 UTC. The sessions were told to take their own times from `date -u`
and to read the open list themselves, so no correction was sent.

## Owed next

The merge queue for what the sessions open; then wave 6 package checks on dev;
then the final full-suite run. Given the amount of other work merging, the
package list for wave 6 is every package, so wave 6 and the full run may be
one run. Decide that when the units have merged.

Full suite: not run since `36c52358`.
