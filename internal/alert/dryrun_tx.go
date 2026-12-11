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

// dryRunStatementTimeoutMS is the statement timeout New gives an Evaluator's dry-run
// transactions. A dry-run runs from an API request, so it gets its own limit rather
// than the connection default (DB_STATEMENT_TIMEOUT_MS).
const dryRunStatementTimeoutMS = 10000

// ErrDryRunTimeLimit is returned, wrapped, when a dry-run statement exceeds the
// dry-run transaction's statement timeout while the caller's context is still live.
var ErrDryRunTimeLimit = errors.New("dry-run exceeded its time limit")

// dryRunTx runs fn in store.OrgReadOnlyTx, a read-only REPEATABLE READ transaction
// scoped to orgID: app.org_id is set and RLS bypass is not, so an org-scoped table
// yields only orgID's rows, and the database refuses any write (dry-run must not
// persist alert_events, PLAN.md §10.6). Its queries read one snapshot, so a merge
// that commits between the whole-corpus and look-back queries is seen by neither.
// statementTimeoutMS sets the transaction's statement timeout when > 0. An error from
// fn that is PostgreSQL's query_canceled while ctx is live is the statement timeout,
// and is returned wrapping ErrDryRunTimeLimit; once ctx has ended, the cancellation is
// the caller's, and the error is returned as it is.
func (e *Evaluator) dryRunTx(ctx context.Context, orgID uuid.UUID, statementTimeoutMS int, fn func(*sql.Tx) error) error {
	return store.OrgReadOnlyTx(ctx, e.db, orgID, statementTimeoutMS, func(tx *sql.Tx) error {
		err := fn(tx)
		var pgErr *pgconn.PgError
		if err != nil && ctx.Err() == nil && errors.As(err, &pgErr) && pgErr.Code == store.SQLStateQueryCanceled {
			return fmt.Errorf("%w: %w", ErrDryRunTimeLimit, err)
		}
		return err
	})
}
