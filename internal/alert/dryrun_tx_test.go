// ABOUTME: Integration tests for the dry-run transaction: read-only, scoped to the caller's org, with a statement timeout.
// ABOUTME: Covers a refused write, the session settings inside it, and how a timeout and a cancelled request are reported.
package alert

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestNew_SetsTheDryRunStatementTimeout(t *testing.T) {
	t.Parallel()
	e := New(nil, nil, nil, nil, 0)
	if e.dryRunTimeoutMS != 10000 {
		t.Fatalf("dry-run statement timeout = %d ms, want 10000", e.dryRunTimeoutMS)
	}
}

func TestDryRunTx_RefusesWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	e := newCandidateScanEvaluator(tdb)
	org := tdb.MustCreateOrg(t, ctx, "dry-run write refusal")

	err := e.dryRunTx(ctx, org.ID, dryRunStatementTimeoutMS, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery)
			 VALUES ($1, $2, 'CVE-2024-0001', 'hash', true, false)`, org.ID, uuid.New())
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25006" {
		t.Fatalf("write in the dry-run transaction: got %v, want SQLSTATE 25006 read_only_sql_transaction", err)
	}
}

func TestDryRunTx_ScopesToTheOrgWithoutBypassAndSetsTheTimeout(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	e := newCandidateScanEvaluator(tdb)
	org := tdb.MustCreateOrg(t, ctx, "dry-run settings")

	var orgSetting, bypass, timeout, readOnly, isolation string
	err := e.dryRunTx(ctx, org.ID, dryRunStatementTimeoutMS, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT current_setting('app.org_id'),
			COALESCE(current_setting('app.bypass_rls', true), ''),
			current_setting('statement_timeout'),
			current_setting('transaction_read_only'),
			current_setting('transaction_isolation')`).Scan(&orgSetting, &bypass, &timeout, &readOnly, &isolation)
	})
	if err != nil {
		t.Fatalf("dryRunTx: %v", err)
	}
	if orgSetting != org.ID.String() {
		t.Errorf("app.org_id = %q, want %q", orgSetting, org.ID)
	}
	if bypass == "on" {
		t.Error("app.bypass_rls is on in the dry-run transaction")
	}
	if timeout != "10s" {
		t.Errorf("statement_timeout = %q, want 10s", timeout)
	}
	if readOnly != "on" {
		t.Errorf("transaction_read_only = %q, want on", readOnly)
	}
	if isolation != "repeatable read" {
		t.Errorf("transaction_isolation = %q, want repeatable read", isolation)
	}
}

func TestDryRunTx_StatementTimeoutIsTheTimeLimitError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	e := newCandidateScanEvaluator(tdb)
	org := tdb.MustCreateOrg(t, ctx, "dry-run timeout")

	err := e.dryRunTx(ctx, org.ID, 50, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "SELECT pg_sleep(1)")
		return err
	})
	if !errors.Is(err, ErrDryRunTimeLimit) {
		t.Fatalf("statement timeout: got %v, want ErrDryRunTimeLimit", err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		t.Errorf("statement timeout: got %v, want the PostgreSQL error kept in the chain", err)
	}
}

func TestDryRunTx_CancelledRequestIsNotTheTimeLimitError(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	org := tdb.MustCreateOrg(t, context.Background(), "dry-run cancelled")
	e := newCandidateScanEvaluator(tdb)

	// The statement timeout fires first and yields a real query_canceled error; the
	// request context ends before dryRunTx sees that error, as when a client leaves
	// while a timed-out query is returning. The time limit is then not reported.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := e.dryRunTx(ctx, org.ID, 50, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "SELECT pg_sleep(1)")
		cancel()
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		t.Fatalf("cancelled request: got %v, want the statement timeout's SQLSTATE 57014 error", err)
	}
	if errors.Is(err, ErrDryRunTimeLimit) {
		t.Fatalf("cancelled request reported as the time limit: %v", err)
	}
}
