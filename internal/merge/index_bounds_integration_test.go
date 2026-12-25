// ABOUTME: Integration tests for feed text too long for an index: ecosystems, severities, CWE IDs, vendor values and record IDs.
// ABOUTME: One such value must not fail the merge of its CVE, and a left-out package entry must leave no trace in what readers and alert rules use.
package merge_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// leftOutFields returns the msg of every warning about cveID logged under this
// test's request_id, sorted.
func leftOutFields(t *testing.T, logs *testutil.CapturedLog, cveID string) []string {
	t.Helper()
	var msgs []string
	for _, record := range logs.JSONRecords(t, "request_id", t.Name()) {
		if record["level"] == "WARN" && record["cve_id"] == cveID {
			msgs = append(msgs, record["msg"].(string))
		}
	}
	slices.Sort(msgs)
	return msgs
}

// An ecosystem over the index limit names no real registry or distribution. An entry
// whose ecosystem starts with a shorter one, up to a colon, is stored under that one
// without a version range, and any other is left out. Both are logged as warnings, and
// the rest of the CVE is stored. The test replaces the default logger, so it does not run
// in parallel.
func TestIngest_LongEcosystem(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	s := testutil.NewTestDB(t)
	ctx := logpkg.Enrich(context.Background(), "request_id", t.Name())

	const cveID = "CVE-2026-30201"
	if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{
		CVEID: cveID, SourceID: "OSV-LONG-ECOSYSTEM",
		AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: testutil.RandomText(t, 4096, 'a', 26), PackageName: "pkg", Fixed: "1.0"},
			{Ecosystem: "Debian:12:" + testutil.RandomText(t, 4096, 'a', 26), PackageName: "openssl",
				RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "3.0", Events: json.RawMessage(`[{"introduced":"0"},{"fixed":"3.0"}]`)},
			{Ecosystem: "npm", PackageName: "lodash", Fixed: "4.17.21"},
		},
	}, "osv"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	pkgs, err := generated.New(s.DB()).GetCVEAffectedPackages(ctx, cveID)
	if err != nil {
		t.Fatalf("GetCVEAffectedPackages: %v", err)
	}
	var stored []string
	for _, p := range pkgs {
		stored = append(stored, fmt.Sprintf("%.40s %s introduced=%q fixed=%q events=%v",
			p.Ecosystem, p.PackageName, p.Introduced.String, p.Fixed.String, p.Events.Valid))
	}
	slices.Sort(stored)
	if want := []string{
		`Debian:12 openssl introduced="" fixed="" events=false`,
		`npm lodash introduced="" fixed="4.17.21" events=false`,
	}; !slices.Equal(stored, want) {
		t.Errorf("stored packages\n got %q\nwant %q", stored, want)
	}
	if fixes := fixFirstSeenRows(t, s, cveID); len(fixes) != 0 {
		t.Errorf("recorded %d fix first-seen rows, want none for a range without its ecosystem", len(fixes))
	}
	want := []string{
		"merge: ecosystem too long to index, left out",
		"merge: end of an ecosystem and its version range too long to index, left out",
	}
	if got := leftOutFields(t, logs, cveID); !slices.Equal(got, want) {
		t.Errorf("warnings = %q, want %q", got, want)
	}
}

// changeState is what alert evaluation and search read of a CVE's packages.
type changeState struct {
	MaterialHash, MatchInputsHash, SearchDocument string
	Modified, Rechecked                           sql.NullTime
}

func readChangeState(t *testing.T, s *testutil.TestDB, cveID string) changeState {
	t.Helper()
	var c changeState
	if err := s.DB().QueryRowContext(context.Background(), `
		SELECT c.material_hash, c.match_inputs_hash, si.fts_document::text,
		       c.date_modified_canonical, c.date_match_inputs_changed
		FROM cves c JOIN cve_search_index si USING (cve_id) WHERE c.cve_id = $1`, cveID,
	).Scan(&c.MaterialHash, &c.MatchInputsHash, &c.SearchDocument, &c.Modified, &c.Rechecked); err != nil {
		t.Fatalf("read change state of %s: %v", cveID, err)
	}
	return c
}

// A left-out entry is absent from both change hashes and the search document, as it is
// from the stored packages. If it were hashed, a change to it would fire alert rules
// again for a CVE that shows no change. The test captures the warnings from the default
// logger, so it does not run in parallel.
func TestIngest_LeftOutPackageChangesNothing(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	for _, tc := range []struct{ name, ecosystem, packageName string }{
		{"ecosystem of 257 bytes", testutil.RandomText(t, 257, 'a', 26), "sentinelname"},
		{"package name of 1,025 bytes", "npm", "sentinelname " + testutil.RandomText(t, 1012, 'a', 26)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testutil.NewTestDB(t)
			const cveID = "CVE-2026-30202"
			patch := feed.CanonicalPatch{
				CVEID: cveID, SourceID: "OSV-LEFT-OUT",
				AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "lodash", Fixed: "4.17.21"}},
			}
			mustIngest(t, s, patch, "osv")
			before := readChangeState(t, s, cveID)

			for _, fixed := range []string{"1.0", "2.0"} {
				with := patch
				with.AffectedPackages = append(slices.Clone(patch.AffectedPackages),
					feed.AffectedPackage{Ecosystem: tc.ecosystem, PackageName: tc.packageName, Fixed: fixed})
				mustIngest(t, s, with, "osv")
				if after := readChangeState(t, s, cveID); after != before {
					t.Errorf("a left-out entry fixed in %s changed the CVE:\n got %+v\nwant %+v", fixed, after, before)
				}
			}
		})
	}
}

// A severity over the bound gives way to the next source's, a CWE ID over it is left
// out of the union, and a vendor value over it is stored as absent. The test replaces
// the default logger, so it does not run in parallel.
func TestIngest_LongLabelsAreLeftOut(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	s := testutil.NewTestDB(t)
	ctx := logpkg.Enrich(context.Background(), "request_id", t.Name())

	const cveID = "CVE-2026-30203"
	high, long, fixState := "HIGH", testutil.RandomText(t, 4096, 'a', 26), testutil.RandomText(t, 4096, 'a', 26)
	for _, src := range []struct {
		name  string
		patch feed.CanonicalPatch
	}{
		{"ghsa", feed.CanonicalPatch{CVEID: cveID, SourceID: "GHSA-1", Severity: &high}},
		{"nvd", feed.CanonicalPatch{CVEID: cveID, SourceID: cveID, Severity: &long,
			CWEIDs: []string{"CWE-79", "CWE-" + long}}},
		{"redhat", feed.CanonicalPatch{CVEID: cveID, SourceID: cveID,
			VendorEnrichment: &feed.VendorEnrichment{VendorSeverity: &long, VendorFixState: &fixState}}},
	} {
		if err := merge.Ingest(ctx, s.Store, src.patch, src.name); err != nil {
			t.Fatalf("Ingest from %s: %v", src.name, err)
		}
	}

	cve, err := s.GetCVE(ctx, cveID)
	if err != nil || cve == nil {
		t.Fatalf("GetCVE: %v, %v", cve, err)
	}
	if cve.Severity.String != high || !slices.Equal(cve.CweIds, []string{"CWE-79"}) {
		t.Errorf("severity %.20q, %d CWE IDs; want HIGH from ghsa and CWE-79 alone", cve.Severity.String, len(cve.CweIds))
	}
	var vendorSeverity, vendorFixState sql.NullString
	if err := s.DB().QueryRowContext(ctx,
		"SELECT vendor_severity, vendor_fix_state FROM cve_vendor_enrichment WHERE cve_id = $1", cveID,
	).Scan(&vendorSeverity, &vendorFixState); err != nil {
		t.Fatalf("read vendor enrichment: %v", err)
	}
	if vendorSeverity.Valid || vendorFixState.Valid {
		t.Errorf("vendor severity stored: %v, fix state stored: %v; want neither", vendorSeverity.Valid, vendorFixState.Valid)
	}
	for _, what := range []string{"severity", "CWE ID", "vendor severity", "vendor fix state"} {
		if msgs := leftOutFields(t, logs, cveID); !slices.Contains(msgs, "merge: "+what+" too long to index, left out") {
			t.Errorf("no warning names the %s: %q", what, msgs)
		}
	}
}

// A value of exactly its bound is stored, and an index whose columns are all at their
// bounds at once holds the row. The random letters are one byte each and do not compress.
func TestIngest_TextAtTheBoundsIsStored(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	text := func(n int) string { return testutil.RandomText(t, n, 'a', 26) }

	cveID, sourceID, source := text(512), text(512), text(merge.MaxSourceNameBytes)
	label := text(256)
	pkg := feed.AffectedPackage{Ecosystem: text(256), PackageName: text(1024), Fixed: "1.0"}
	if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{
		CVEID: cveID, SourceID: sourceID, Severity: &label, CWEIDs: []string{label},
		AffectedPackages: []feed.AffectedPackage{pkg},
	}, source); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	// Only the vendor feeds can hold enrichment.
	if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{
		CVEID: cveID, SourceID: sourceID,
		VendorEnrichment: &feed.VendorEnrichment{VendorSeverity: &label, VendorFixState: &label},
	}, merge.SourceRedHat); err != nil {
		t.Fatalf("Ingest of vendor enrichment: %v", err)
	}

	var stored int
	if err := s.DB().QueryRowContext(ctx, `
		SELECT count(*) FROM cves c
		JOIN cve_affected_packages p USING (cve_id)
		JOIN cve_sources cs USING (cve_id)
		JOIN cve_vendor_enrichment v USING (cve_id)
		WHERE c.cve_id = $1 AND c.severity = $2 AND c.cwe_ids = ARRAY[$2]
		  AND v.vendor_severity = $2 AND v.vendor_fix_state = $2
		  AND p.ecosystem = $3 AND p.package_name = $4
		  AND cs.source_id = $5 AND cs.source_name = $6`,
		cveID, label, pkg.Ecosystem, pkg.PackageName, sourceID, source).Scan(&stored); err != nil {
		t.Fatalf("count: %v", err)
	}
	if stored != 1 {
		t.Errorf("found %d CVEs holding every value at its bound, want 1", stored)
	}
}

// A record whose ID is over the bound cannot be stored, and the caller can tell.
func TestIngest_LongIDIsRefused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	long := testutil.RandomText(t, 513, 'a', 26)
	for _, patch := range []feed.CanonicalPatch{
		{CVEID: long, SourceID: "OSV-1"},
		{CVEID: "CVE-2026-30204", SourceID: long},
		{CVEID: long},
	} {
		if err := merge.Ingest(context.Background(), s.Store, patch, "osv"); !errors.Is(err, merge.ErrIDTooLong) {
			t.Errorf("Ingest with IDs of %d and %d bytes: %v, want ErrIDTooLong", len(patch.CVEID), len(patch.SourceID), err)
		}
	}
	var n int
	if err := s.DB().QueryRowContext(context.Background(), "SELECT count(*) FROM cve_sources").Scan(&n); err != nil || n != 0 {
		t.Errorf("stored %d source rows, %v; want none", n, err)
	}
}

// A range whose events hold a number jsonb refuses keeps its bounds and loses the events,
// which no reader uses. No retry could store them, so they must not fail the merge.
func TestIngest_EventsWithUnstorableNumberAreLeftOut(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cveID = "CVE-2026-30205"
	events := json.RawMessage(`[{"introduced":"0"},{"fixed":"1.0"},{"fixed":1e200000}]`)
	pkgs := []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "lodash", Introduced: "0", Fixed: "1.0", Events: events}}
	mustIngest(t, s, feed.CanonicalPatch{CVEID: cveID, SourceID: "OSV-NUMBER", AffectedPackages: pkgs}, "osv")

	rows, err := generated.New(s.DB()).GetCVEAffectedPackages(context.Background(), cveID)
	if err != nil {
		t.Fatalf("GetCVEAffectedPackages: %v", err)
	}
	if len(rows) != 1 || rows[0].Fixed.String != "1.0" || rows[0].Events.Valid {
		t.Errorf("stored %+v, want the range fixed in 1.0 without its events", rows)
	}
	if string(pkgs[0].Events) != string(events) {
		t.Errorf("Ingest changed the caller's events to %s", pkgs[0].Events)
	}
}
