// ABOUTME: Verifies the upgrade schedules a single assessment job for stored CVEs.
// ABOUTME: Checks the value constraint and rollback with populated package rows.
package migrations_test

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/merge"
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

func TestAssessmentRecoveryInstructions(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile("../docs/deployment/upgrading.md")
	if err != nil {
		t.Fatal(err)
	}
	var recovery string
	for block := range strings.SplitSeq(string(guide), "```sql") {
		query, _, ok := strings.Cut(block, "```")
		if ok && strings.Contains(query, "INSERT INTO job_queue") && strings.Contains(query, "system_assess_versions") {
			recovery = query
			break
		}
	}
	if recovery == "" {
		t.Fatal("missing assessment recovery query")
	}
	ctx := t.Context()
	db := testutil.NewTestDB(t).DB()
	check := func(want string) {
		t.Helper()
		for range 2 {
			if _, err := db.ExecContext(ctx, recovery); err != nil {
				t.Fatal(err)
			}
		}
		var n int
		err := db.QueryRowContext(ctx, `SELECT count(*) FROM job_queue
			WHERE queue='system_assess_versions' AND status='pending' AND payload=$1::jsonb`, want).Scan(&n)
		if err != nil || n != 1 {
			t.Fatalf("recovery scheduled %d jobs with payload %s, want one: %v", n, want, err)
		}
	}
	check("{}")
	const cursor = `{"revision":1,"after":"CVE-2025-13473"}`
	if _, err := db.ExecContext(ctx, `UPDATE job_queue SET status='dead', payload=$1::jsonb
		WHERE queue='system_assess_versions'`, cursor); err != nil {
		t.Fatal(err)
	}
	check(cursor)
}

func TestUnassessedVersionsRollbackRechecksMarkedCVEs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := testutil.NewTestDB(t)
	marked := testutil.DjangoAdvisory()
	db.MustIngest(t, ctx, marked, "osv")
	plain := testutil.DjangoAdvisory()
	plain.CVEID, plain.SourceID, plain.DescriptionPrimary = "CVE-2026-44012", "plain", nil
	db.MustIngest(t, ctx, plain, "osv")

	type state struct {
		material, inputs  string
		modified, changed time.Time
	}
	read := func(id string) state {
		t.Helper()
		var s state
		err := db.DB().QueryRowContext(ctx, `SELECT material_hash, COALESCE(match_inputs_hash, ''),
			date_modified_canonical, date_match_inputs_changed FROM cves WHERE cve_id=$1`, id).
			Scan(&s.material, &s.inputs, &s.modified, &s.changed)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	before, untouched := read(marked.CVEID), read(plain.CVEID)
	m := newMigrator(t, db)
	if err := m.Migrate(83); err != nil {
		t.Fatal(err)
	}
	down := read(marked.CVEID)
	if down.inputs == before.inputs || !down.changed.After(before.changed) {
		t.Errorf("rollback did not signal removal of the statement: %+v -> %+v", before, down)
	}
	if err := m.Migrate(84); err != nil {
		t.Fatal(err)
	}
	if _, done, err := merge.AssessVersions(ctx, db.AppStore, merge.AssessmentProgress{}, time.Minute); err != nil || !done {
		t.Fatalf("reassess: done %v, err %v", done, err)
	}
	after := read(marked.CVEID)
	if after.inputs != before.inputs || !after.changed.After(down.changed) {
		t.Errorf("restored statement did not trigger reevaluation: %+v -> %+v", down, after)
	}
	if after.material != before.material || !after.modified.Equal(before.modified) || read(plain.CVEID) != untouched {
		t.Error("rollback or reassessment changed material data or an unmarked CVE")
	}
}
