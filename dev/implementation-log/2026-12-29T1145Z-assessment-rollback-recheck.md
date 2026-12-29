# fix(migrations): recheck marked CVEs on rollback and re-upgrade

## What was done

Verified the Astra review finding on migration 84. Dropping the marks left the same match input hash in place through the next upgrade, so neither removal nor restoration reached batch evaluation.

## Decisions

Clear the nullable match hash and stamp the evaluator date before dropping the column, only for CVEs with a statement. The migration touches global data and uses the existing cursor index. Material data stays unchanged.

## Quality checks

TestUnassessedVersionsRollbackRechecksMarkedCVEs failed on both transitions before the fix. Both migration 84 tests passed on PostgreSQL after the change, including the unmarked control. The first recompilation exhausted Windows memory and the retry used a bounded Go heap.
