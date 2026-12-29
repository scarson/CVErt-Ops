// ABOUTME: Checks stored package marks across advisory edits and alias changes.
// ABOUTME: Verifies that only the match inputs move when the statement changes.
package merge_test

import (
	"database/sql"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestIngestPackageStatement(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const a, b = "CVE-2026-40001", "CVE-2026-40002"
	plain := "Primary description."
	mustIngest(t, s, feed.CanonicalPatch{CVEID: a, DescriptionPrimary: &plain}, "nvd")
	p := withPackage(a, "GHSA-a", "pkg")
	mustIngest(t, s, p, "osv")
	read := func(id, kind string) (string, string) {
		t.Helper()
		var material, inputs string
		var mark sql.NullString
		err := s.DB().QueryRowContext(t.Context(), `SELECT material_hash,match_inputs_hash,unassessed_versions
 FROM cves JOIN cve_affected_packages USING (cve_id) WHERE cve_id=$1`, id).Scan(&material, &inputs, &mark)
		if err != nil {
			t.Fatal(err)
		}
		if mark.String != kind || mark.Valid != (kind != "") || countRows(t, s, "cve_affected_packages", id) != 1 {
			t.Fatalf("%s: mark %v, want %q on one range", id, mark, kind)
		}
		return material, inputs
	}
	m, h := read(a, "")
	p.SourceID = "GHSA-b"
	text := "Older releases were not tested."
	p.DescriptionPrimary = &text
	mustIngest(t, s, p, "osv")
	if m2, h2 := read(a, "other"); m2 != m || h2 == h {
		t.Fatal("statement must change only the match inputs")
	}
	p.DescriptionPrimary = nil
	mustIngest(t, s, p, "osv")
	if m2, h2 := read(a, ""); m2 != m || h2 != h {
		t.Fatal("removing a statement must restore both hashes")
	}
	p.DescriptionPrimary = &text
	mustIngest(t, s, p, "osv")
	p.CVEID = b
	mustIngest(t, s, p, "osv")
	read(a, "")
	read(b, "other")
}
