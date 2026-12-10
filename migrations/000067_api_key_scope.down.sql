-- ABOUTME: Revokes live watch-scoped API keys, then removes api_keys.scope and its check constraint.
-- ABOUTME: Down migration for 000067_api_key_scope.

-- A binary without scope enforcement would accept a watch key as a full key
-- with its role's access, so every live watch key is revoked before the scope
-- column is dropped. golang-migrate splits this file on every semicolon, which
-- rules out a DO block. To keep the file safe to run again after the column is
-- gone, ADD COLUMN IF NOT EXISTS puts back a column in which every key is
-- 'full', so the UPDATE then revokes nothing, and the DROPs remove it again.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'full';

UPDATE api_keys SET revoked_at = now() WHERE scope = 'watch' AND revoked_at IS NULL;

ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS api_keys_scope_check;

ALTER TABLE api_keys DROP COLUMN IF EXISTS scope;
