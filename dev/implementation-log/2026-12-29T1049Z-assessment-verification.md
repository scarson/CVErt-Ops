# docs: record verification of unassessed release lines

## What was done

Verified the implementation against the handoff and approved design. The [release line assessment results](2026-12-29T1028Z-release-line-assessment-results.md) cover the corpus replay, remaining limits and timing comparison.

## Decisions

Review led to a decision rule revision in the hash for marked packages, retry guidance, checks on stored alerts and digest content, and a complete reason list test. CPE items and support dates remain separate work.

## Quality checks

All 52 Go packages with tests passed go test ./... -count=1 -timeout=600s with Docker Desktop, Git Bash for the migration scripts and GOMAXPROCS=4. One earlier run failed TestRemoveOrphanedContainers. The failure did not recur in ten isolated runs or in the full rerun. The cause remains unconfirmed. Go lint reported zero issues and a deprecation warning for the existing exhaustruct setting. All 2,884 web tests passed with one worker. Web lint, type checking, production build and schema regeneration passed. Migration numbering passed through 84.
