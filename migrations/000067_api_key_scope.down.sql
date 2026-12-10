-- ABOUTME: Revokes live watch-scoped API keys, then removes api_keys.scope and its check constraint.
-- ABOUTME: Down migration for 000067_api_key_scope.

-- api_keys has FORCE ROW LEVEL SECURITY, so a migration role that is not a
-- superuser matches no rows without this setting. The migrate command runs
-- each statement in autocommit, so a transaction-scoped setting would not
-- reach the update. Statement text may not contain a semicolon except as a
-- terminator, because the migrate command splits the file on them.
SET app.bypass_rls = 'on';

-- A binary without scope enforcement would accept a watch key as a full key
-- with its role's access, so every live watch key is revoked before the scope
-- column is dropped. The split on semicolons rules out a DO block. To keep the
-- file safe to run again after the column is gone, ADD COLUMN IF NOT EXISTS
-- puts back a column in which every key is 'full', so the UPDATE then revokes
-- nothing, and the DROPs remove it again.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'full';

UPDATE api_keys SET revoked_at = now() WHERE scope = 'watch' AND revoked_at IS NULL;

RESET app.bypass_rls;

ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS api_keys_scope_check;

ALTER TABLE api_keys DROP COLUMN IF EXISTS scope;
