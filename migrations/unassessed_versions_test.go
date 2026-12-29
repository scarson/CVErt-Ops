// ABOUTME: Verifies the upgrade schedules a single assessment job for stored CVEs.
// ABOUTME: Checks the value constraint and rollback with populated package rows.
package migrations_test

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestUnassessedVersionsUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := testutil.NewTestDB(t)
	db.MustIngest(t, ctx, testutil.DjangoAdvisory(), "osv")
	m := newMigrator(t, db)
	for _, step := range []struct {
		version uint
		jobs    int
	}{{83, 0}, {84, 1}, {83, 0}, {84, 1}} {
		if err := m.Migrate(step.version); err != nil {
			t.Fatal(err)
		}
		var n int
		err := db.DB().QueryRowContext(ctx, `SELECT count(*) FROM job_queue WHERE queue='system_assess_versions' AND status='pending'`).Scan(&n)
		if err != nil || n != step.jobs {
			t.Fatalf("version %d: jobs %d, want %d, err %v", step.version, n, step.jobs, err)
		}
	}
	_, err := db.DB().ExecContext(ctx, `UPDATE cve_affected_packages SET unassessed_versions='invalid'`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "unassessed_versions_kind" {
		t.Fatalf("invalid statement: got %v, want check violation on unassessed_versions_kind", err)
	}
}
