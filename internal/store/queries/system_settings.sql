-- name: InsertSystemSettingIfAbsent :exec
INSERT INTO system_settings (key, value)
VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING;

-- name: GetSystemSetting :one
SELECT value FROM system_settings WHERE key = $1;
