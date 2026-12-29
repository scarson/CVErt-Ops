// ABOUTME: Exercises resumable assessment of existing package rows under the merge lock.
// ABOUTME: Checks revision boundaries, retry, and which changes reach alert evaluation.
package merge_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestAssessVersions(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := t.Context()
	p := testutil.DjangoAdvisory()
	s.MustIngest(t, ctx, p, "osv")
	var wantHash string
	if err := s.DB().QueryRowContext(ctx, "SELECT match_inputs_hash FROM cves WHERE cve_id=$1", p.CVEID).Scan(&wantHash); err != nil {
		t.Fatal(err)
	}
	plain := withPackage("CVE-2026-44012", "GHSA-plain", "plain")
	s.MustIngest(t, ctx, plain, "ghsa")
	exec := func(stmt string) {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE cve_affected_packages SET unassessed_versions=NULL")
	exec(`UPDATE cves SET material_hash='keep',match_inputs_hash='stale',date_modified_canonical='2000-01-01',date_match_inputs_changed='2000-01-01'`)
	exec(`ALTER TABLE cve_affected_packages ADD CONSTRAINT stop_assess CHECK (unassessed_versions IS NULL)`)
	progress, done, err := merge.AssessVersions(ctx, s.AppStore, merge.AssessmentProgress{}, 0)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "stop_assess" || done || progress.After != "" {
		t.Fatalf("advanced on failure: %+v %v %v", progress, done, err)
	}
	exec("ALTER TABLE cve_affected_packages DROP CONSTRAINT stop_assess")
	progress, done, err = merge.AssessVersions(ctx, s.AppStore, progress, 0)
	if err != nil || done || progress.After != p.CVEID {
		t.Fatalf("first slice: %+v %v %v", progress, done, err)
	}
	var n int
	err = s.DB().QueryRowContext(ctx, `SELECT count(*) FROM cves JOIN cve_affected_packages USING(cve_id)
 WHERE material_hash='keep' AND date_modified_canonical='2000-01-01'
 AND match_inputs_hash=$1 AND date_match_inputs_changed>'2000-01-01' AND unassessed_versions='unsupported'`, wantHash).Scan(&n)
	if err != nil || n != len(p.AffectedPackages) {
		t.Fatalf("updated %d ranges, want %d: %v", n, len(p.AffectedPackages), err)
	}
	exec(`UPDATE cves SET date_match_inputs_changed='2000-01-01'`)
	progress, done, err = merge.AssessVersions(ctx, s.AppStore, progress, time.Minute)
	if err != nil || !done || progress.After != plain.CVEID {
		t.Fatalf("resume: %+v %v %v", progress, done, err)
	}
	progress.Revision--
	progress, done, err = merge.AssessVersions(ctx, s.AppStore, progress, 0)
	if err != nil || done || progress.After != p.CVEID {
		t.Fatalf("revision: %+v %v %v", progress, done, err)
	}
	err = s.DB().QueryRowContext(ctx, `SELECT count(*) FROM cves WHERE date_match_inputs_changed='2000-01-01' AND material_hash='keep' AND (cve_id=$1 OR match_inputs_hash='stale')`, p.CVEID).Scan(&n)
	if err != nil || n != 2 {
		t.Fatalf("unchanged statements moved: %d %v", n, err)
	}
	// A different rule can change a verdict even when its text patterns still select the same packages.
	exec(`UPDATE cves SET match_inputs_hash='different-rule' WHERE cve_id='CVE-2025-13473'`)
	progress.Revision--
	if _, done, err = merge.AssessVersions(ctx, s.AppStore, progress, time.Minute); err != nil || !done {
		t.Fatalf("rule revision: done %v, err %v", done, err)
	}
	err = s.DB().QueryRowContext(ctx, `SELECT count(*) FROM cves WHERE match_inputs_hash=$1 AND date_match_inputs_changed>'2000-01-01'`, wantHash).Scan(&n)
	if err != nil || n != 1 {
		t.Fatalf("rule revision missed marked CVE: %d, %v", n, err)
	}
}
