# merge: re-evaluate marked packages on decision rule changes

## What was done

The match hash of a marked CVE includes a decision rule revision. The job checks marked rows even if the same text still applies, and updates the evaluator date only when the hash differs.

## Decisions

A pattern change resets the walk without changing the decision rule revision. A decision change also invalidates hashes of marked CVEs. Unmarked CVEs keep their hashes. The upgrade guide includes the status query and recovery after retry exhaustion.

## Quality checks

TestAssessVersions reproduced a stale marked CVE before the fix. All merge, migration and worker tests passed in the repository run. The script test failed under WSL and passed under Git Bash. Go lint reported zero issues.
