# test: verify statement changes across versioned alerts and checks

## What was done

The API and evaluator exercise the same Django releases and six bounds through the merge pipeline. A statement alone opens and closes an alert.

## Decisions

Age the corpus and the list between evaluations to ensure a source statement drives the change.

## Quality checks

The Django checks missed both unassessed versions before the verdict change. All three API and alert integration tests passed uncached.
