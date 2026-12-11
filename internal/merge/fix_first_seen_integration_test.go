// ABOUTME: Integration tests for the merge's record of when each distribution fix was first seen.
// ABOUTME: Covers real OSV distribution advisories, withdrawal, long versions and the late-binding CVE ID move.
package merge_test

import (
	"context"
	"database/sql"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func fixFirstSeenRows(t *testing.T, s *testutil.TestDB, cveID string) []generated.GetCVEFixFirstSeenRow {
	t.Helper()
	rows, err := generated.New(s.DB()).GetCVEFixFirstSeen(context.Background(), cveID)
	if err != nil {
		t.Fatalf("GetCVEFixFirstSeen(%s): %v", cveID, err)
	}
	return rows
}

// setFixFirstSeen sets the first_seen_at of one recorded fix, so a test can place
// sightings at known times or mark one as stored before tracking began.
func setFixFirstSeen(t *testing.T, s *testutil.TestDB, cveID, packageName string, at sql.NullTime) {
	t.Helper()
	res, err := s.DB().ExecContext(context.Background(),
		"UPDATE cve_fix_first_seen SET first_seen_at = $3 WHERE cve_id = $1 AND package_name = $2",
		cveID, packageName, at)
	if err != nil {
		t.Fatalf("set first_seen_at of %s/%s: %v", cveID, packageName, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("set first_seen_at of %s/%s: %d rows, %v", cveID, packageName, n, err)
	}
}

const babelCVE = "CVE-2021-42771"

// The Debian advisory lists python-babel fixed in 2.8.0+dfsg.1-7 for Debian 11 to 14.
var babelDebianEcosystems = []string{"Debian:11", "Debian:12", "Debian:13", "Debian:14"}

// goldenBabelAdvisory returns a real OSV advisory about CVE-2021-42771 filed under
// that CVE. The OSV distribution records (DEBIAN-CVE-*, ALPINE-CVE-*) name their CVE
// in "upstream", which the adapter does not read, so they are stored under their
// own IDs. Filing one under the CVE, as a CVE alias would, lets one merge hold a
// distribution advisory beside other advisories of the CVE.
func goldenBabelAdvisory(t *testing.T, sourceID string) feed.CanonicalPatch {
	t.Helper()
	p := testutil.GoldenAdvisory(t, "osv", sourceID)
	p.CVEID = babelCVE
	return p
}

func TestIngest_DistroFixRecordsFirstSeen(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	mustIngest(t, s, goldenBabelAdvisory(t, "PYSEC-2021-421"), "osv")
	mustIngest(t, s, goldenBabelAdvisory(t, "DEBIAN-CVE-2021-42771"), "osv")

	var pypi int
	if err := s.DB().QueryRowContext(context.Background(),
		"SELECT count(*) FROM cve_affected_packages WHERE cve_id = $1 AND ecosystem = 'PyPI' AND fixed <> ''",
		babelCVE).Scan(&pypi); err != nil {
		t.Fatalf("count PyPI ranges: %v", err)
	}
	if pypi == 0 {
		t.Fatal("the PyPI advisory stored no fixed range: the test would prove nothing")
	}

	rows := fixFirstSeenRows(t, s, babelCVE)
	var ecosystems []string
	for _, r := range rows {
		ecosystems = append(ecosystems, r.Ecosystem)
		if r.PackageName != "python-babel" || r.FixedVersion != "2.8.0+dfsg.1-7" {
			t.Errorf("row %+v, want python-babel fixed in 2.8.0+dfsg.1-7", r)
		}
		if !r.FirstSeenAt.Valid {
			t.Errorf("%s: first_seen_at is NULL, want the merge's time", r.Ecosystem)
		}
	}
	if !reflect.DeepEqual(ecosystems, babelDebianEcosystems) {
		t.Errorf("recorded ecosystems %v, want %v and no PyPI row", ecosystems, babelDebianEcosystems)
	}
}

// A fix's row is written once. A later merge, including one whose sources no
// longer list the fix, neither moves its date nor removes it.
func TestIngest_RemergeKeepsFixFirstSeen(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	debian := goldenBabelAdvisory(t, "DEBIAN-CVE-2021-42771")
	mustIngest(t, s, debian, "osv")
	first := fixFirstSeenRows(t, s, babelCVE)
	if len(first) != len(babelDebianEcosystems) {
		t.Fatalf("first merge recorded %d fixes, want %d", len(first), len(babelDebianEcosystems))
	}

	mustIngest(t, s, debian, "osv")
	if again := fixFirstSeenRows(t, s, babelCVE); !reflect.DeepEqual(again, first) {
		t.Errorf("after a second merge: %+v, want %+v", again, first)
	}

	withoutDebian14 := debian
	withoutDebian14.AffectedPackages = nil
	for _, p := range debian.AffectedPackages {
		if p.Ecosystem != "Debian:14" {
			withoutDebian14.AffectedPackages = append(withoutDebian14.AffectedPackages, p)
		}
	}
	if len(withoutDebian14.AffectedPackages) == len(debian.AffectedPackages) {
		t.Fatal("the advisory has no Debian:14 range: the test would prove nothing")
	}
	mustIngest(t, s, withoutDebian14, "osv")
	if after := fixFirstSeenRows(t, s, babelCVE); !reflect.DeepEqual(after, first) {
		t.Errorf("after the fix left the sources: %+v, want %+v", after, first)
	}
}

// A withdrawn advisory contributes nothing to the merge, so its fixes are not
// recorded, whether it is the CVE's only advisory or another one is live.
func TestIngest_WithdrawnAdvisoryRecordsNoFix(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	alpine := goldenBabelAdvisory(t, "ALPINE-CVE-2021-42771")
	if len(alpine.AffectedPackages) == 0 || alpine.AffectedPackages[0].Fixed == "" {
		t.Fatal("the Alpine advisory has no fixed range: the test would prove nothing")
	}
	alpine.IsWithdrawn = true

	mustIngest(t, s, alpine, "osv")
	if rows := fixFirstSeenRows(t, s, babelCVE); len(rows) != 0 {
		t.Errorf("only a withdrawn advisory: recorded %+v, want none", rows)
	}

	mustIngest(t, s, goldenBabelAdvisory(t, "DEBIAN-CVE-2021-42771"), "osv")
	rows := fixFirstSeenRows(t, s, babelCVE)
	if len(rows) != len(babelDebianEcosystems) {
		t.Errorf("recorded %d fixes, want %d from the live Debian advisory", len(rows), len(babelDebianEcosystems))
	}
	for _, r := range rows {
		if !strings.HasPrefix(r.Ecosystem, "Debian:") {
			t.Errorf("recorded %s from the withdrawn advisory", r.Ecosystem)
		}
	}
}

// A fixed version is unbounded feed text. The row's key is a digest, so a version
// longer than a btree row can hold is still recorded.
func TestIngest_LongDistroFixedVersionIsRecorded(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cve = "CVE-2026-30101"
	fixed := testutil.RandomText(t, 3200, 'a', 26)
	mustIngest(t, s, feed.CanonicalPatch{
		CVEID: cve, SourceID: "DEBIAN-" + cve,
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "Debian:12", PackageName: "pkg", Introduced: "0", Fixed: fixed}},
	}, "osv")

	rows := fixFirstSeenRows(t, s, cve)
	if len(rows) != 1 || rows[0].FixedVersion != fixed {
		t.Errorf("recorded %d rows, want the one 3,200-byte fixed version", len(rows))
	}
}

// When an advisory stored under its native ID gains a CVE alias and the CVE is not
// stored yet, the record is renamed, and its fixes keep their dates.
func TestIngest_RenameMovesFixFirstSeen(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	native := testutil.GoldenAdvisory(t, "osv", "DEBIAN-CVE-2021-42771")
	if native.CVEID != native.SourceID {
		t.Fatalf("the golden advisory is filed under %s, want its own ID", native.CVEID)
	}
	debian := goldenBabelAdvisory(t, "DEBIAN-CVE-2021-42771")
	mustIngest(t, s, native, "osv")
	if _, err := s.DB().ExecContext(context.Background(),
		"UPDATE cve_fix_first_seen SET first_seen_at = NULL WHERE cve_id = $1 AND ecosystem = 'Debian:11'",
		native.CVEID); err != nil {
		t.Fatalf("mark Debian:11 as stored before tracking: %v", err)
	}
	before := fixFirstSeenRows(t, s, native.CVEID)
	if len(before) != len(babelDebianEcosystems) {
		t.Fatalf("native record has %d fixes, want %d", len(before), len(babelDebianEcosystems))
	}

	mustIngest(t, s, debian, "osv")

	if rows := fixFirstSeenRows(t, s, native.CVEID); len(rows) != 0 {
		t.Errorf("%d rows left under %s", len(rows), native.CVEID)
	}
	if after := fixFirstSeenRows(t, s, babelCVE); !reflect.DeepEqual(after, before) {
		t.Errorf("under %s: %+v, want the native record's %+v", babelCVE, after, before)
	}
}

// When an advisory stored under its native ID gains the alias of a CVE that is
// already stored, its fixes join the CVE's. A fix both hold keeps the earlier
// sighting, and a sighting from before tracking began counts as the earliest. When
// both sightings are from before tracking began, the target's row is left as it is.
func TestIngest_CollisionMovesFixFirstSeenKeepingEarliest(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const native, cve = "DEBIAN-native-30102", "CVE-2026-30102"
	fix := func(name string) feed.AffectedPackage {
		return feed.AffectedPackage{Ecosystem: "Debian:12", PackageName: name, Introduced: "0", Fixed: "1.0-1"}
	}
	oldAdvisory := feed.CanonicalPatch{CVEID: native, SourceID: native, AffectedPackages: []feed.AffectedPackage{
		fix("null-old"), fix("Earlier-Old"), fix("earlier-target"), fix("null-target"), fix("only-old"), fix("Both-Null"),
	}}
	mustIngest(t, s, oldAdvisory, "osv")
	mustIngest(t, s, feed.CanonicalPatch{CVEID: cve, SourceID: "DEBIAN-" + cve, AffectedPackages: []feed.AffectedPackage{
		fix("null-old"), fix("earlier-old"), fix("earlier-target"), fix("null-target"), fix("only-target"), fix("both-null"),
	}}, "osv")

	t2020 := sql.NullTime{Time: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}
	t2021 := sql.NullTime{Time: time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}
	t2022 := sql.NullTime{Time: time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}
	for _, set := range []struct {
		cveID, name string
		at          sql.NullTime
	}{
		{native, "null-old", sql.NullTime{}},
		{cve, "null-old", t2020},
		{native, "Earlier-Old", t2020},
		{cve, "earlier-old", t2021},
		{native, "earlier-target", t2021},
		{cve, "earlier-target", t2020},
		{native, "null-target", t2020},
		{cve, "null-target", sql.NullTime{}},
		{native, "only-old", t2022},
		{cve, "only-target", t2021},
		{native, "Both-Null", sql.NullTime{}},
		{cve, "both-null", sql.NullTime{}},
	} {
		setFixFirstSeen(t, s, set.cveID, set.name, set.at)
	}

	oldAdvisory.CVEID = cve
	mustIngest(t, s, oldAdvisory, "osv")

	if rows := fixFirstSeenRows(t, s, native); len(rows) != 0 {
		t.Errorf("%d rows left under %s", len(rows), native)
	}
	got := map[string]sql.NullTime{}
	for _, r := range fixFirstSeenRows(t, s, cve) {
		got[r.PackageName] = r.FirstSeenAt
	}
	want := map[string]sql.NullTime{
		"null-old":       {},
		"Earlier-Old":    t2020, // the earlier sighting's spelling is kept with its date
		"earlier-target": t2020,
		"null-target":    {},
		"only-old":       t2022,
		"only-target":    t2021,
		"both-null":      {}, // neither sighting is earlier, so the target's spelling stays
	}
	if len(got) != len(want) {
		t.Errorf("rows %v, want %v", got, want)
	}
	for name, w := range want {
		g, ok := got[name]
		if !ok {
			t.Errorf("%s: no row", name)
			continue
		}
		if g.Valid != w.Valid || !g.Time.Equal(w.Time) {
			t.Errorf("%s: first_seen_at %v, want %v", name, g, w)
		}
	}
}

// The CVE ID move of first-seen rows runs as cvert_ops_app, whose privileges come
// only from migration GRANTs. The collision moves a row, deletes the old ID's rows,
// and updates a target row that a moved row conflicts with, so it needs SELECT,
// INSERT, UPDATE and DELETE on cve_fix_first_seen.
func TestIngest_CollisionMovesFixFirstSeen_AsAppRole(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve = "DEBIAN-native-30103", "CVE-2026-30103"
	fix := func(name string) feed.AffectedPackage {
		return feed.AffectedPackage{Ecosystem: "Debian:12", PackageName: name, Introduced: "0", Fixed: "1.0-1"}
	}
	ingest := func(patch feed.CanonicalPatch) {
		t.Helper()
		if err := merge.Ingest(ctx, s.AppStore, patch, merge.SourceOSV); err != nil {
			t.Fatalf("Ingest(%s) as the application role: %v", patch.CVEID, err)
		}
	}
	oldAdvisory := feed.CanonicalPatch{CVEID: native, SourceID: native,
		AffectedPackages: []feed.AffectedPackage{fix("only-old"), fix("both")}}
	ingest(oldAdvisory)
	ingest(feed.CanonicalPatch{CVEID: cve, SourceID: "DEBIAN-" + cve,
		AffectedPackages: []feed.AffectedPackage{fix("both"), fix("only-target")}})

	t2020 := sql.NullTime{Time: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}
	t2021 := sql.NullTime{Time: time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}
	setFixFirstSeen(t, s, native, "only-old", t2021)
	setFixFirstSeen(t, s, native, "both", t2020)
	setFixFirstSeen(t, s, cve, "both", t2021)
	setFixFirstSeen(t, s, cve, "only-target", t2021)

	oldAdvisory.CVEID = cve
	ingest(oldAdvisory)

	if rows := fixFirstSeenRows(t, s, native); len(rows) != 0 {
		t.Errorf("%d rows left under %s", len(rows), native)
	}
	got := map[string]sql.NullTime{}
	for _, r := range fixFirstSeenRows(t, s, cve) {
		got[r.PackageName] = r.FirstSeenAt
	}
	want := map[string]sql.NullTime{
		"only-old":    t2021,
		"both":        t2020, // the moved sighting is earlier and replaces the target's
		"only-target": t2021,
	}
	if len(got) != len(want) {
		t.Errorf("rows under %s: %v, want %v", cve, got, want)
	}
	for name, w := range want {
		if g, ok := got[name]; !ok || !g.Valid || !g.Time.Equal(w.Time) {
			t.Errorf("%s: first_seen_at %v (row present %v), want %v", name, g, ok, w)
		}
	}
}
