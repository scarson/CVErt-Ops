-- name: LockPeriodicJobSchedule :exec
-- Serializes the enqueues of one periodic job across every process until the
-- transaction ends. The first key is the class of these locks ('JOBS' in ASCII).
SELECT pg_advisory_xact_lock(1246708307, hashtext(sqlc.arg(lock_key)::text));

-- name: EnqueuePeriodicJob :execrows
-- Enqueues a job with one attempt unless one is pending or running, or a run of it
-- completed within the interval. The caller holds LockPeriodicJobSchedule, taken in an
-- earlier statement, so this statement sees every enqueue and completed run before it.
-- system_jobs_log holds the completed runs because the retention cleanup deletes
-- finished rows from job_queue. A run with a later time than now, recorded while the
-- server's clock was ahead, does not count: it would hold back every run until then.
INSERT INTO job_queue (queue, payload, lock_key, max_attempts)
SELECT sqlc.arg(queue)::text, '{}'::jsonb, sqlc.arg(lock_key)::text, 1
WHERE NOT EXISTS (
    SELECT 1 FROM job_queue
    WHERE lock_key = sqlc.arg(lock_key)::text AND status IN ('pending', 'running')
)
  AND NOT EXISTS (
    SELECT 1 FROM system_jobs_log
    WHERE job_type = sqlc.arg(queue)::text
      AND status = 'success'
      AND ended_at > now() - (sqlc.arg(interval_seconds)::bigint * interval '1 second')
      AND ended_at <= now()
)
ON CONFLICT (lock_key) WHERE status IN ('pending', 'running') DO NOTHING;

-- name: RecordSystemJobRun :exec
-- Records a completed run of a periodic job. job_type is the job's queue name.
INSERT INTO system_jobs_log (job_type, started_at, ended_at, status)
VALUES (@job_type, @started_at, now(), 'success');

-- name: GetDatabaseTime :one
SELECT now()::timestamptz AS database_time;
