# worker: recompute package statements on upgrade in resumable slices

## What was done

Migration 84 enqueues a maintenance job when packages exist. The shared worker registration covers serve and worker. A revision change restarts the walk.

## Decisions

The worker takes the merge lock per CVE. It only writes changed marks and stamps the match input hash and date as its last statement. Each transaction has a one-minute deadline. The queue retries a failed slice without advancing past the failed CVE.

## Quality checks

The migration and worker tests first observed no queued job and an unclaimed job respectively. Round trip, replay after failure, revision reset, timestamp isolation and worker tests passed on Docker. Bounded Go parallelism after a Windows paging limit stopped compilation.
