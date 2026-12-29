# check: flag unassessed release lines in package checks and watchlists

## What was done

Both readers carry statement scope into the shared decision after package and CNA verdicts are combined.

## Decisions

Only a clear verdict can change. Use native order for the lower bound and canonical release lines for equality. Count the statement in the check byte budget.

## Quality checks

Django and reader tests reproduced missed matches. The check suite and focused Docker store tests passed uncached.
