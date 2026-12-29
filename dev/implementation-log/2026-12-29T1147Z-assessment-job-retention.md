# docs: restart package assessment after job retention

## What was done

Reproduced the Astra finding by executing the upgrade guide query in PostgreSQL after the queue was empty. The job retention period defaults to 24 hours and covers dead jobs.

## Decisions

Offer a full replay when no row remains. Preserve the cursor for a dead job and retain the active lock key. A retained successful job is left alone.

## Quality checks

TestAssessmentRecoveryInstructions scheduled zero jobs before the change. The documented query now passes with a missing row and a dead job, including repeat invocations.
