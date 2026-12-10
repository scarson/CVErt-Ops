-- ABOUTME: Removes api_keys.scope and its check constraint.
-- ABOUTME: Down migration for 000067_api_key_scope.

ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS api_keys_scope_check;

ALTER TABLE api_keys DROP COLUMN IF EXISTS scope;
