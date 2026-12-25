-- name: ClaimJob :one
-- SKIP LOCKED: skip rows locked by other workers; returns nil if no job available.
-- Atomically increments attempts and sets status=running in one round trip.
UPDATE job_queue
SET
    status    = 'running',
    locked_by = $2,
    locked_at = now(),
    attempts  = attempts + 1
WHERE id = (
    SELECT jq.id
    FROM job_queue jq
    WHERE jq.queue = $1
      AND jq.status = 'pending'
      AND jq.run_after <= now()
    ORDER BY jq.priority DESC, jq.created_at
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
RETURNING *;

-- name: CompleteJob :execrows
-- A job that EnqueueJobOrRerun asked to run again while it ran (run_after > locked_at)
-- returns to 'pending' with all its attempts instead of succeeding.
-- Affects no row unless the caller's claim still holds the job: stale recovery may have
-- released it, and another claim may have taken it since. locked_at tells two claims of
-- one worker apart when attempts was set back between them.
UPDATE job_queue
SET
    status      = CASE WHEN run_after > locked_at THEN 'pending' ELSE 'succeeded' END,
    attempts    = CASE WHEN run_after > locked_at THEN 0 ELSE attempts END,
    finished_at = CASE WHEN run_after > locked_at THEN NULL ELSE now() END,
    locked_by   = NULL,
    locked_at   = NULL
WHERE id = @id
  AND status = 'running'
  AND locked_by = @locked_by
  AND attempts = @attempts
  AND locked_at = @locked_at;

-- name: FailJob :execrows
-- Moves job to 'pending' with exponential backoff, or 'dead' if attempts exhausted.
-- A job that EnqueueJobOrRerun asked to run again while it ran (run_after > locked_at)
-- returns to 'pending' with all its attempts and no backoff.
-- Note: attempts was already incremented by ClaimJob.
-- Affects no row unless the caller's claim still holds the job (see CompleteJob).
UPDATE job_queue
SET
    last_error  = @last_error,
    locked_by   = NULL,
    locked_at   = NULL,
    status      = CASE
                      WHEN run_after > locked_at THEN 'pending'
                      WHEN attempts >= max_attempts THEN 'dead'
                      ELSE 'pending'
                  END,
    attempts    = CASE WHEN run_after > locked_at THEN 0 ELSE attempts END,
    run_after   = CASE
                      WHEN run_after > locked_at THEN run_after
                      WHEN attempts >= max_attempts THEN run_after
                      ELSE now() + (power(2, attempts) * interval '1 second')
                  END,
    finished_at = CASE
                      WHEN run_after > locked_at THEN NULL
                      WHEN attempts >= max_attempts THEN now()
                      ELSE NULL
                  END
WHERE id = @id
  AND status = 'running'
  AND locked_by = @locked_by
  AND attempts = @attempts
  AND locked_at = @locked_at;

-- name: ContinueJob :execrows
-- Returns the job to 'pending' with the payload its next run starts from and with all its
-- attempts, to run again once the delay has passed. The row keeps its lock key throughout,
-- so no second job can be enqueued between two runs.
-- Affects no row unless the caller's claim still holds the job (see CompleteJob).
UPDATE job_queue
SET
    status     = 'pending',
    payload    = @payload,
    attempts   = 0,
    last_error = NULL,
    run_after  = now() + (sqlc.arg(delay_seconds)::bigint * interval '1 second'),
    locked_by  = NULL,
    locked_at  = NULL
WHERE id = @id
  AND status = 'running'
  AND locked_by = @locked_by
  AND attempts = @attempts
  AND locked_at = @locked_at;

-- name: RecoverStaleJobs :many
-- Releases the lock of jobs stuck in 'running' state longer than the given number
-- of seconds. A job with attempts left returns to 'pending'; a job that has used
-- all its attempts (attempts was incremented by ClaimJob) becomes 'dead', so a job
-- that keeps killing its worker is not retried forever.
-- Called by the stale-lock recovery goroutine every minute.
-- $1 is the stale threshold in whole seconds (e.g. 300 = 5 minutes).
-- Uses integer multiplication instead of ::interval cast — pgx sends int64
-- as binary int8 which PostgreSQL cannot cast directly to interval (pitfall).
UPDATE job_queue
SET
    status      = CASE
                      WHEN attempts >= max_attempts THEN 'dead'
                      ELSE 'pending'
                  END,
    finished_at = CASE
                      WHEN attempts >= max_attempts THEN now()
                      ELSE finished_at
                  END,
    last_error  = CASE
                      WHEN attempts >= max_attempts
                          THEN 'worker stopped responding; job lock reclaimed after its last attempt'
                      ELSE last_error
                  END,
    locked_by   = NULL,
    locked_at   = NULL
WHERE status = 'running'
  AND locked_at < now() - ($1 * INTERVAL '1 second')
RETURNING id, queue, lock_key;

-- name: EnqueueJob :one
INSERT INTO job_queue (queue, priority, payload, lock_key, max_attempts, run_after)
VALUES ($1, $2, $3, $4, $5, coalesce($6, now()))
ON CONFLICT (lock_key) WHERE status IN ('pending', 'running') DO NOTHING
RETURNING id;

-- name: EnqueueJobOrRerun :exec
-- Enqueues a job, or has the one with the lock key run once more: a pending job is left as
-- it is, since its run is still to come, and a running job gets a run_after later than its
-- locked_at, which CompleteJob and FailJob read as "run again". A claim sets locked_at no
-- earlier than run_after, so a running job has run_after > locked_at only after this
-- statement. GREATEST keeps that true if the clock was set back since the claim. created_at
-- becomes the time of the request, so the next run waits behind the jobs already enqueued:
-- ClaimJob takes the oldest job of a priority first.
INSERT INTO job_queue (queue, priority, payload, lock_key, max_attempts)
VALUES (@queue, @priority, @payload, @lock_key::text, @max_attempts)
ON CONFLICT (lock_key) WHERE status IN ('pending', 'running') DO UPDATE
SET run_after  = GREATEST(now(), job_queue.locked_at + interval '1 microsecond'),
    created_at = now()
WHERE job_queue.status = 'running';

-- name: HasPendingOrRunningJob :one
SELECT EXISTS(
    SELECT 1 FROM job_queue
    WHERE lock_key = @lock_key::text AND status IN ('pending', 'running')
) AS has_job;

-- name: SetPendingJobPayload :one
-- Replaces the payload of the pending job with the lock key. No row when there is no
-- such job, it is running, or it has this payload already.
UPDATE job_queue SET payload = @payload
WHERE lock_key = @lock_key::text AND status = 'pending' AND payload IS DISTINCT FROM @payload
RETURNING id;
