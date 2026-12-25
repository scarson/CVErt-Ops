-- ABOUTME: sqlc queries for AI usage quota tracking and quota overrides.
-- ABOUTME: Counters are per-org per-feature per-day; overrides are per-org per-feature.

-- name: IncrementAIUsage :one
-- Counts one request against daily_limit on the current UTC day and returns that day. Returns
-- no row, and changes nothing, when the count has reached the limit. The ON CONFLICT condition
-- reads the latest committed count, so concurrent requests cannot pass the limit together. A
-- negative limit is unlimited. A limit of 0 must not insert the first row either.
INSERT INTO ai_usage_counters (org_id, feature, date, count, input_tokens, output_tokens)
SELECT @org_id::uuid, @feature::text, (now() AT TIME ZONE 'UTC')::date, 1, 0, 0
WHERE @daily_limit::bigint <> 0
ON CONFLICT (org_id, feature, date)
DO UPDATE SET count = ai_usage_counters.count + 1
WHERE @daily_limit::bigint < 0 OR ai_usage_counters.count < @daily_limit::bigint
RETURNING date;

-- name: DecrementAIUsage :exec
UPDATE ai_usage_counters
SET count = GREATEST(count - 1, 0)
WHERE org_id = $1 AND feature = $2 AND date = $3;

-- name: UpdateAIUsageTokens :exec
UPDATE ai_usage_counters
SET input_tokens = input_tokens + $4,
    output_tokens = output_tokens + $5
WHERE org_id = $1 AND feature = $2 AND date = $3;

-- name: GetAIQuotaOverride :one
SELECT daily_limit FROM ai_quota_overrides
WHERE org_id = $1 AND feature = $2;

-- name: SetAIQuotaOverride :exec
INSERT INTO ai_quota_overrides (org_id, feature, daily_limit)
VALUES ($1, $2, $3)
ON CONFLICT (org_id, feature)
DO UPDATE SET daily_limit = EXCLUDED.daily_limit;

-- name: DeleteAIQuotaOverride :exec
DELETE FROM ai_quota_overrides WHERE org_id = $1 AND feature = $2;

-- name: ListAIQuotaOverrides :many
SELECT org_id, feature, daily_limit FROM ai_quota_overrides
ORDER BY org_id, feature;

-- name: ListAIQuotaOverridesForOrg :many
SELECT feature, daily_limit FROM ai_quota_overrides
WHERE org_id = $1
ORDER BY feature;
