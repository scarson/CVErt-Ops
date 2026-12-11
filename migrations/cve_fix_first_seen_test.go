// ABOUTME: Upgrade test for migration 000069 from 000068: every distribution fix already stored in
// ABOUTME: cve_affected_packages gets a cve_fix_first_seen row with no date, and no other package row gets one.
package migrations_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/golang-migrate/migrate/v4"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/migrations"
)

// seededFix is one cve_fix_first_seen row, with the package name in lower case
// because the table keeps whichever spelling it saw first.
type seededFix struct {
	CVEID        string
	Ecosystem    string
	PackageName  string
	FixedVersion string
	Dated        bool
}

func readSeededFixes(t *testing.T, ctx context.Context, tdb *testutil.TestDB) []seededFix {
	t.Helper()
	rows, err := tdb.DB().QueryContext(ctx, `SELECT cve_id, ecosystem, lower(package_name), fixed_version, first_seen_at IS NOT NULL
		FROM cve_fix_first_seen ORDER BY cve_id, ecosystem, lower(package_name), fixed_version`)
	if err != nil {
		t.Fatalf("read cve_fix_first_seen: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var got []seededFix
	for rows.Next() {
		var f seededFix
		if err := rows.Scan(&f.CVEID, &f.Ecosystem, &f.PackageName, &f.FixedVersion, &f.Dated); err != nil {
			t.Fatalf("scan cve_fix_first_seen: %v", err)
		}
		got = append(got, f)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("cve_fix_first_seen rows: %v", err)
	}
	return got
}

func requireFixFirstSeenTable(t *testing.T, ctx context.Context, tdb *testutil.TestDB, want bool) {
	t.Helper()
	var exists bool
	if err := tdb.DB().QueryRowContext(ctx, `SELECT to_regclass('cve_fix_first_seen') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatalf("look up cve_fix_first_seen: %v", err)
	}
	if exists != want {
		t.Fatalf("cve_fix_first_seen exists = %v, want %v", exists, want)
	}
}

// TestCveFixFirstSeenMigration_SeedsStoredDistributionFixes builds a database
// with stored package rows, takes it down to 000068 and applies 000069. Every
// stored distribution fix gets one row with no date, meaning it was present
// before tracking began. Rows of other ecosystems, rows with no fixed version, GIT
// ranges and rows whose CVE does not exist get none. A fix recorded after the migration keeps the seeded row's NULL.
func TestCveFixFirstSeenMigration_SeedsStoredDistributionFixes(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	const cveID = "CVE-2026-0069"
	const debianFix = "3.0.15-1~deb12u1"
	description := "Distribution fix seed fixture"
	patch := feed.CanonicalPatch{
		CVEID:              cveID,
		Status:             "Published",
		DescriptionPrimary: &description,
		AffectedPackages: []feed.AffectedPackage{
			// Three ranges with one fix: the merge keeps each, because their
			// introduced versions differ, and one spells the name differently.
			{Ecosystem: "Debian:12", PackageName: "openssl", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: debianFix},
			{Ecosystem: "Debian:12", PackageName: "openssl", RangeType: "ECOSYSTEM", Introduced: "3.0.0", Fixed: debianFix},
			{Ecosystem: "Debian:12", PackageName: "OpenSSL", RangeType: "ECOSYSTEM", Introduced: "3.1.0", Fixed: debianFix},
			{Ecosystem: "Red Hat:enterprise_linux:9::baseos", PackageName: "openssl", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1:3.0.7-27.el9"},
			// A distro with no release suffix.
			{Ecosystem: "Alpine", PackageName: "busybox", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.36.1-r2"},
			// One package with an ECOSYSTEM range and a GIT range: the GIT range's
			// fixed value is a source commit, not a shipped version, so it gets no row.
			{Ecosystem: "Debian:12", PackageName: "linux", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "6.1.159-1"},
			{Ecosystem: "Debian:12", PackageName: "linux", RangeType: "GIT", Introduced: "0", Fixed: "8f2a1c9e0b7d"},
			// Distribution rows with no fixed version.
			{Ecosystem: "Debian:12", PackageName: "libfoo", RangeType: "ECOSYSTEM", Introduced: "0"},
			{Ecosystem: "Ubuntu:24.04:LTS", PackageName: "libbar", RangeType: "ECOSYSTEM", Introduced: "0", LastAffected: "1.2"},
			// Fixed rows of ecosystems that are not distributions, one with a suffix.
			{Ecosystem: "PyPI", PackageName: "requests", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.31.0"},
			{Ecosystem: "Packagist:packages.example.org", PackageName: "vendor/pkg", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.0.1"},
		},
	}
	if err := merge.Ingest(ctx, tdb.Store, patch, merge.SourceOSV); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
	var stored int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM cve_affected_packages WHERE cve_id = $1`, cveID).Scan(&stored); err != nil {
		t.Fatalf("count package rows: %v", err)
	}
	if stored != len(patch.AffectedPackages) {
		t.Fatalf("setup: %d package rows stored, want %d", stored, len(patch.AffectedPackages))
	}

	// The database starts at the latest migration, so it migrates to explicit
	// versions: later migrations come down first.
	m := newMigrator(t, tdb)
	if err := m.Migrate(68); err != nil {
		t.Fatalf("migrate down to 000068: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 68)
	requireFixFirstSeenTable(t, ctx, tdb, false)

	// cve_affected_packages has no foreign key to cves. No pipeline path leaves
	// a package row without its CVE, so this one is inserted directly. The seed
	// must skip it, or the new table's foreign key fails the whole seed.
	const orphanCVEID = "CVE-2026-0070"
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO cve_affected_packages (cve_id, ecosystem, package_name, range_type, introduced, fixed)
		VALUES ($1, 'Debian:12', 'openssl', 'ECOSYSTEM', '0', $2)`, orphanCVEID, debianFix); err != nil {
		t.Fatalf("insert package row without a CVE: %v", err)
	}

	if err := m.Migrate(69); err != nil {
		t.Fatalf("migrate up to 000069: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 69)
	want := []seededFix{
		{CVEID: cveID, Ecosystem: "Alpine", PackageName: "busybox", FixedVersion: "1.36.1-r2"},
		{CVEID: cveID, Ecosystem: "Debian:12", PackageName: "linux", FixedVersion: "6.1.159-1"},
		{CVEID: cveID, Ecosystem: "Debian:12", PackageName: "openssl", FixedVersion: debianFix},
		{CVEID: cveID, Ecosystem: "Red Hat:enterprise_linux:9::baseos", PackageName: "openssl", FixedVersion: "1:3.0.7-27.el9"},
	}
	if got := readSeededFixes(t, ctx, tdb); !slices.Equal(got, want) {
		t.Fatalf("after up: rows %+v, want %+v", got, want)
	}

	// The up file is safe to run again, as a retried deploy would.
	runMigrationFile(t, ctx, tdb.DB(), "000069_cve_fix_first_seen.up.sql")
	if got := readSeededFixes(t, ctx, tdb); !slices.Equal(got, want) {
		t.Fatalf("after a second up: rows %+v, want %+v", got, want)
	}

	latest, err := migrations.LatestVersion()
	if err != nil {
		t.Fatalf("latest migration version: %v", err)
	}
	if err := m.Migrate(uint(latest)); err != nil && !errors.Is(err, migrate.ErrNoChange) { //nolint:gosec // G115: migration versions are small positive numbers
		t.Fatalf("migrate up to %d: %v", latest, err)
	}

	// Recording the seeded fix again, as the application role, keeps its NULL.
	// A fix not seen before is dated.
	q := generated.New(tdb.AppStore.DB())
	if err := q.InsertCVEFixFirstSeen(ctx, generated.InsertCVEFixFirstSeenParams{
		CveID:         cveID,
		Ecosystems:    []string{"Debian:12", "Debian:13"},
		PackageNames:  []string{"OPENSSL", "openssl"},
		FixedVersions: []string{debianFix, "3.5.1-1"},
	}); err != nil {
		t.Fatalf("InsertCVEFixFirstSeen: %v", err)
	}
	want = slices.Insert(want, 3, seededFix{CVEID: cveID, Ecosystem: "Debian:13", PackageName: "openssl", FixedVersion: "3.5.1-1", Dated: true})
	if got := readSeededFixes(t, ctx, tdb); !slices.Equal(got, want) {
		t.Errorf("after recording fixes: rows %+v, want %+v", got, want)
	}

	if err := m.Migrate(68); err != nil {
		t.Fatalf("migrate down to 000068 again: %v", err)
	}
	requireFixFirstSeenTable(t, ctx, tdb, false)
	if err := m.Migrate(uint(latest)); err != nil { //nolint:gosec // G115: migration versions are small positive numbers
		t.Fatalf("migrate back up to %d: %v", latest, err)
	}
	if got := readSeededFixes(t, ctx, tdb); len(got) != 4 || slices.ContainsFunc(got, func(f seededFix) bool { return f.Dated }) {
		t.Errorf("after down and up: rows %+v, want the four undated seeded rows", got)
	}
}
