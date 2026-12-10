-- ABOUTME: Adds api_keys.scope, which limits what routes a key may call.
-- ABOUTME: 'full' keeps a key's role-capped access, and 'watch' allows only watchlist upkeep and reads.

-- Existing keys take the default and keep their current access. No index: the
-- column is read only from the row already found by key_hash. The check
-- constraint is part of the column definition, so IF NOT EXISTS skips both
-- together and the file is safe to run again.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'full'
    CONSTRAINT api_keys_scope_check CHECK (scope IN ('full', 'watch'));
