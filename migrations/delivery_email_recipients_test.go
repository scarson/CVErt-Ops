// ABOUTME: Applies migration 000081 on real Postgres, down then up then up again then down.
// ABOUTME: Checks the two recipient columns on notification_deliveries and what an existing row gets.
package migrations_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// assertRecipientColumns checks that notification_deliveries has want recipient columns, each
// an array of text that is never NULL and empty by default.
func assertRecipientColumns(t *testing.T, ctx context.Context, db *sql.DB, want int) {
	t.Helper()
	var all, fit int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), count(*) FILTER (WHERE udt_name = '_text' AND is_nullable = 'NO' AND column_default = '''{}''::text[]')
		FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'notification_deliveries'
		  AND column_name IN ('recipients_accepted', 'recipients_refused')`).Scan(&all, &fit); err != nil {
		t.Fatalf("read columns: %v", err)
	}
	if all != want || fit != want {
		t.Errorf("%d recipient columns, %d of the wanted type and default, want %d and %d", all, fit, want, want)
	}
}

func TestDeliveryEmailRecipientsMigration(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	runMigrationFile(t, ctx, db, "000081_delivery_email_recipients.down.sql")
	assertRecipientColumns(t, ctx, db, 0)

	org := tdb.MustCreateOrg(t, ctx, "Recipients")
	rule := tdb.MustCreateAlertRule(t, ctx, org.ID, "Recipients")
	if _, err := db.ExecContext(ctx, `
		WITH channel AS (
			INSERT INTO notification_channels (org_id, name, type, config)
			VALUES ($1, 'Mail', 'email', '{"recipients":["a@example.com"]}') RETURNING id)
		INSERT INTO notification_deliveries (org_id, rule_id, channel_id, kind, status, payload, last_error, last_error_for_org)
		SELECT $1, $2, id, 'alert', 'failed', '{}', 'refused', 'refused' FROM channel`, org.ID, rule.ID); err != nil {
		t.Fatalf("insert delivery: %v", err)
	}

	runMigrationFile(t, ctx, db, "000081_delivery_email_recipients.up.sql")
	assertRecipientColumns(t, ctx, db, 2)
	var status string
	var empty, protected bool
	if err := db.QueryRowContext(ctx, `
		SELECT d.status, d.recipients_accepted = '{}' AND d.recipients_refused = '{}', c.relrowsecurity AND c.relforcerowsecurity
		FROM notification_deliveries d JOIN pg_class c ON c.oid = d.tableoid WHERE d.org_id = $1`, org.ID).
		Scan(&status, &empty, &protected); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	if status != "failed" || !empty || !protected {
		t.Errorf("existing delivery: status %q, no recipients %v, row level security forced %v, want failed, true and true", status, empty, protected)
	}

	// The up file is safe to run again, as a retried deploy would.
	runMigrationFile(t, ctx, db, "000081_delivery_email_recipients.up.sql")
	assertRecipientColumns(t, ctx, db, 2)

	runMigrationFile(t, ctx, db, "000081_delivery_email_recipients.down.sql")
	assertRecipientColumns(t, ctx, db, 0)
}
