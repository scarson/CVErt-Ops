-- migrate:no-transaction
-- ABOUTME: Makes account emails unique whatever their letter case, with a unique index on lower(email).
-- ABOUTME: Stops with an explanation when two accounts already share an address, and changes no account.

-- The migrate command splits this file on semicolons, so it cannot hold a DO
-- block that raises an exception. When no address is shared this query returns
-- no row and evaluates no cast. Otherwise the cast fails, and its error quotes
-- the text. The text names account IDs and no address, because it is logged.
SELECT CAST('cannot make account emails unique regardless of letter case: '
    || count(*) || ' email address(es) belong to more than one account, for example to users '
    || min(shared.user_ids)
    || '. No account was changed. Follow "Accounts Whose Emails Differ Only in Case" in docs/deployment/upgrading.md'
    AS integer)
FROM (
    SELECT string_agg(id::text, ', ' ORDER BY created_at, id) AS user_ids
    FROM users
    GROUP BY lower(email)
    HAVING count(*) > 1
) AS shared
HAVING count(*) > 0;

-- A concurrent build that fails leaves an invalid index of this name, which
-- IF NOT EXISTS would accept as the finished one.
DROP INDEX CONCURRENTLY IF EXISTS users_email_lower_uq;

-- Lookups compare lower(email) with lower() of the address they are given, so
-- this index serves them, and only Postgres decides what folds to what.
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS users_email_lower_uq ON users (lower(email));

DROP INDEX CONCURRENTLY IF EXISTS users_email_uq;
