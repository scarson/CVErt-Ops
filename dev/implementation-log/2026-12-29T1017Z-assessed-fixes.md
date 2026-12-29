# check: exclude unassessed release lines from suggested fixes

## What was done

The check and item messages use the same fix selection on the combined outcome.

## Decisions

Reuse the package bounds when testing CNA fix candidates, including the two-start condition.

## Quality checks

TestUnassessedCNAFix caught an unsafe recommendation in both callers. All internal/check tests passed uncached, including assessed and above-range controls.
