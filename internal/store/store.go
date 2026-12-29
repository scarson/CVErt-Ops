// ABOUTME: Central data access layer with dual-layer tenant isolation (orgID param + RLS).
// ABOUTME: Provides transaction helpers: withOrgTx (API), withBypassTx (auth), WorkerTx (background).
package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// DefaultQueryExecMode is how a deployment sends queries unless DB_QUERY_EXEC_MODE
// says otherwise. pgx learns each statement's parameter types once per connection,
// so a []byte reaches a jsonb column as JSON and a bytea column as bytes. Every
// execution re-sends the SQL as an unnamed statement, so no statement outlives a
// PgBouncer transaction-mode server assignment.
const DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe

// ParseQueryExecMode returns the pgx mode a DB_QUERY_EXEC_MODE value names.
func ParseQueryExecMode(name string) (pgx.QueryExecMode, error) {
	switch name {
	case "cache_describe":
		return pgx.QueryExecModeCacheDescribe, nil
	case "extended_protocol":
		return pgx.QueryExecModeCacheStatement, nil
	default:
		return 0, fmt.Errorf("DB_QUERY_EXEC_MODE %q: must be cache_describe or extended_protocol", name)
	}
}

// ScanTimestampsInUTC makes every connection of a pool built from cfg return timestamptz
// values in UTC. pgx otherwise returns them in the process's time zone, and the API, whose
// timestamps are all UTC, would answer with that zone's offset. The instant is the same
// either way. It covers single values, read through the pool or through a database/sql
// handle on it, and promises nothing for a timestamptz inside an array or a range. It sets
// cfg.AfterConnect.
func ScanTimestampsInUTC(cfg *pgxpool.Config) {
	timestamptz := &pgtype.Type{
		Name:  "timestamptz",
		OID:   pgtype.TimestamptzOID,
		Codec: &pgtype.TimestamptzCodec{ScanLocation: time.UTC},
	}
	cfg.AfterConnect = func(_ context.Context, conn *pgx.Conn) error {
		conn.TypeMap().RegisterType(timestamptz)
		return nil
	}
}

// Store is the central data access object. Callers should use the domain
// methods on the embedded sub-types (CVEStore, FeedStore, JobStore) rather
// than the raw queries or pool directly.
type Store struct {
	pool *pgxpool.Pool
	db   *sql.DB
	q    *generated.Queries
}

// New creates a Store backed by pool. The same pool is used for both
// sqlc-generated queries (via stdlib adapter) and direct pgx transactions.
func New(pool *pgxpool.Pool) *Store {
	db := stdlib.OpenDBFromPool(pool)
	return &Store{
		pool: pool,
		db:   db,
		q:    generated.New(db),
	}
}

// Pool returns the underlying pgxpool for callers that need pgx native
// operations (e.g., merge pipeline advisory locks, worker SKIP LOCKED).
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// DB returns the stdlib-wrapped *sql.DB for use with sqlc Queries.WithTx.
func (s *Store) DB() *sql.DB { return s.db }

// withBypassTx runs fn inside a database/sql transaction with RLS bypass enabled.
// Use for auth-path queries (e.g., LookupAPIKey) that must execute without an
// org context — the application enforces org membership separately.
// NEVER call from org-scoped handler code paths.
func (s *Store) withBypassTx(ctx context.Context, fn func(*generated.Queries) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin bypass tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("set bypass_rls: %w", err)
	}
	if err := fn(s.q.WithTx(tx)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// withBypassRawTx runs fn inside a database/sql transaction with RLS bypass enabled.
// Use for admin/cross-org squirrel queries that need a raw *sql.Tx rather than
// sqlc-generated Queries.
func (s *Store) withBypassRawTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.withBypassRawTxOptions(ctx, nil, fn)
}

// withBypassSnapshotTx is withBypassRawTx in one snapshotTxOptions transaction, for a worker's
// reads that must not mix states from before and after a concurrent change.
func (s *Store) withBypassSnapshotTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.withBypassRawTxOptions(ctx, &snapshotTxOptions, fn)
}

// snapshotTxOptions begin a read-only transaction whose statements all see one state.
var snapshotTxOptions = sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}

// beginBypassTx begins a transaction with RLS bypass enabled, with opts; nil gives the default
// isolation level, read-write. The caller ends it.
func (s *Store) beginBypassTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("begin bypass raw tx: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("set bypass_rls: %w", err)
	}
	return tx, nil
}

// withBypassRawTxOptions is withBypassRawTx with the transaction begun with opts, as
// beginBypassTx does.
func (s *Store) withBypassRawTxOptions(ctx context.Context, opts *sql.TxOptions, fn func(*sql.Tx) error) error {
	tx, err := s.beginBypassTx(ctx, opts)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// withOrgRawTx runs fn inside a database/sql transaction with app.org_id set
// to orgID. Use this for squirrel/dynamic-SQL queries that need a raw *sql.Tx
// rather than sqlc-generated Queries. SET LOCAL resets on commit or rollback —
// safe for pooled connections. NOTE: SET LOCAL does not accept parameterized
// values; formatting is safe because orgID is a typed uuid.UUID, not
// user-supplied text.
func (s *Store) withOrgRawTx(ctx context.Context, orgID uuid.UUID, fn func(*sql.Tx) error) error {
	return s.withOrgRawTxOptions(ctx, orgID, nil, fn)
}

// withOrgSnapshotTx is withOrgRawTx in one read-only REPEATABLE READ snapshot, for
// reads that must not mix states from before and after a concurrent merge.
//
// JIT compilation is off inside it. Its statements are the version check
// lookups, whose estimated cost passes PostgreSQL's JIT thresholds once a
// request has a few keys, and compiling them costs more than it saves
// (measurements in section 9 of
// dev/plans/2026-11-08-version-check-endpoint-design.md).
func (s *Store) withOrgSnapshotTx(ctx context.Context, orgID uuid.UUID, fn func(*sql.Tx) error) error {
	opts := &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	return s.withOrgRawTxOptions(ctx, orgID, opts, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SET LOCAL jit = off"); err != nil {
			return fmt.Errorf("set jit off: %w", err)
		}
		return fn(tx)
	})
}

// withCorpusSnapshotTx runs fn in one read-only REPEATABLE READ transaction, for
// several reads of the global CVE corpus that must not mix states from before
// and after a concurrent merge. Corpus tables have no RLS, so neither app.org_id
// nor app.bypass_rls is set. Never use it for org-scoped tables: with neither
// setting, their RLS policies return no rows.
func (s *Store) withCorpusSnapshotTx(ctx context.Context, fn func(*generated.Queries) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin corpus snapshot tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if err := fn(s.q.WithTx(tx)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// withOrgRawTxOptions is withOrgRawTx with the transaction begun with opts; nil
// gives the default isolation level, read-write.
func (s *Store) withOrgRawTxOptions(ctx context.Context, orgID uuid.UUID, opts *sql.TxOptions, fn func(*sql.Tx) error) error {
	return orgRawTx(ctx, s.db, orgID, opts, fn)
}

// OrgReadOnlyTx runs fn in a read-only REPEATABLE READ transaction on db with
// app.org_id set to orgID and RLS bypass not set, so org-scoped tables yield only
// orgID's rows and PostgreSQL refuses any write. Every statement in fn reads one
// snapshot, so results of several queries do not mix states from before and after
// a concurrent merge. statementTimeoutMS sets the transaction's statement timeout
// when > 0; 0 keeps the connection default. It is for read-only org-scoped
// queries run with a stdlib DB handle outside the Store (the alert rule dry-run,
// whose whole-corpus and look-back queries must agree).
func OrgReadOnlyTx(ctx context.Context, db *sql.DB, orgID uuid.UUID, statementTimeoutMS int, fn func(*sql.Tx) error) error {
	opts := &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	return orgRawTx(ctx, db, orgID, opts, func(tx *sql.Tx) error {
		if statementTimeoutMS > 0 {
			if err := SetStatementTimeout(ctx, tx, statementTimeoutMS); err != nil {
				return fmt.Errorf("set statement timeout: %w", err)
			}
		}
		return fn(tx)
	})
}

// orgRawTx runs fn in a transaction on db begun with opts, with app.org_id set
// to orgID; it commits when fn returns nil and rolls back on an error or panic.
func orgRawTx(ctx context.Context, db *sql.DB, orgID uuid.UUID, opts *sql.TxOptions, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("begin org tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL app.org_id = '%s'", orgID)); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("set org_id: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// withOrgTx runs fn inside a database/sql transaction with app.org_id set to
// orgID. Implements Layer 2 tenant isolation (PLAN.md §6.2) for store-level
// org-scoped methods that use sqlc-generated Queries.
func (s *Store) withOrgTx(ctx context.Context, orgID uuid.UUID, fn func(*generated.Queries) error) error {
	return s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		return fn(s.q.WithTx(tx))
	})
}

// readAcrossOrgs runs read, which uses tx, without the org filter of row-level security, and
// then puts the filter back, also if read fails. tx is a transaction of withOrgRawTx, and the
// setting ends with it. It is for one read inside an org's transaction that has to cover every
// org, such as a count for a limit they share. read must take from the rows only what the org
// may learn, and must not write.
func readAcrossOrgs(ctx context.Context, tx *sql.Tx, read func() error) error {
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		return fmt.Errorf("set bypass_rls: %w", err)
	}
	readErr := read()
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'off'"); err != nil && readErr == nil {
		return fmt.Errorf("reset bypass_rls: %w", err)
	}
	return readErr // after a failed statement the transaction refuses the reset and everything else
}

// OrgTx opens a pgx native transaction and sets app.org_id = orgID for the
// duration of the transaction (PLAN.md §6.2). RLS policies on org-scoped tables
// use this setting to filter rows to the specified org. Safe for connection
// pooling: SET LOCAL resets on commit or rollback.
//
// Use this for all org-scoped write operations from HTTP handlers.
func (s *Store) OrgTx(ctx context.Context, orgID uuid.UUID, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback on panic or fn error
	// SET LOCAL does not accept parameterized values in PostgreSQL; formatting
	// is safe here because orgID is a typed uuid.UUID, not user-supplied text.
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL app.org_id = '%s'", orgID)); err != nil {
		return fmt.Errorf("set org_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// clampInt32 clamps v to [lo, hi] and returns it as int32.
func clampInt32(v, lo, hi int32) int32 {
	return min(max(v, lo), hi)
}

// WorkerTx opens a pgx native transaction with RLS bypass enabled.
// ONLY for background worker goroutines (batch evaluator, EPSS, retention).
// NEVER call from HTTP handler code paths — see PLAN.md §6.2.
func (s *Store) WorkerTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin worker tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		return fmt.Errorf("set bypass_rls: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
