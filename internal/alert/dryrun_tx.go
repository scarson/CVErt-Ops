// ABOUTME: Read-only, org-scoped transaction that alert-rule dry-runs query in, with its own statement timeout.
// ABOUTME: Reports a statement timeout as ErrDryRunTimeLimit, so the API can answer it apart from other failures.
package alert

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/store"
)

// dryRunStatementTimeoutMS is the statement timeout of a dry-run transaction. A
// dry-run runs from an API request, so it gets its own limit rather than the
// connection default (DB_STATEMENT_TIMEOUT_MS).
const dryRunStatementTimeoutMS = 10000

// pgQueryCanceled is PostgreSQL's query_canceled code, which a statement timeout
// reports.
const pgQueryCanceled = "57014"

// ErrDryRunTimeLimit is returned, wrapped, when a dry-run statement exceeds the
// dry-run transaction's statement timeout while the caller's context is still live.
var ErrDryRunTimeLimit = errors.New("dry-run exceeded its time limit")

// dryRunTx runs fn in a read-only transaction scoped to orgID: app.org_id is set and
// RLS bypass is not, so an org-scoped table yields only orgID's rows, and the database
// refuses any write (dry-run must not persist alert_events, PLAN.md §10.6).
// statementTimeoutMS sets the transaction's statement timeout when > 0. An error from
// fn that is PostgreSQL's query_canceled while ctx is live is the statement timeout,
// and is returned wrapping ErrDryRunTimeLimit; once ctx has ended, the cancellation is
// the caller's, and the error is returned as it is.
func (e *Evaluator) dryRunTx(ctx context.Context, orgID uuid.UUID, statementTimeoutMS int, fn func(*sql.Tx) error) error {
	tx, err := e.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin dry-run tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	// SET LOCAL does not accept parameterized values; formatting is safe because
	// orgID is a typed uuid.UUID, not user-supplied text.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL app.org_id = '%s'", orgID)); err != nil {
		return fmt.Errorf("set org_id: %w", err)
	}
	if statementTimeoutMS > 0 {
		if err := store.SetStatementTimeout(ctx, tx, statementTimeoutMS); err != nil {
			return fmt.Errorf("set statement timeout: %w", err)
		}
	}
	if err := fn(tx); err != nil {
		var pgErr *pgconn.PgError
		if ctx.Err() == nil && errors.As(err, &pgErr) && pgErr.Code == pgQueryCanceled {
			return fmt.Errorf("%w: %w", ErrDryRunTimeLimit, err)
		}
		return err
	}
	return tx.Commit()
}
