// ABOUTME: Pins the cve_fix_first_seen migration to this package's definitions.
// ABOUTME: Its seed lists the distros set by name, and its key folds names with FoldedNameSQL.
package ecosystem

import (
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/migrations"
)

// fixFirstSeenMigration returns the body of the up migration that creates
// cve_fix_first_seen.
func fixFirstSeenMigration(t *testing.T) string {
	t.Helper()
	names, err := fs.Glob(migrations.FS, "*_cve_fix_first_seen.up.sql")
	if err != nil {
		t.Fatalf("glob migrations: %v", err)
	}
	if len(names) != 1 {
		t.Fatalf("found %d cve_fix_first_seen up migrations, want 1: %v", len(names), names)
	}
	body, err := fs.ReadFile(migrations.FS, names[0])
	if err != nil {
		t.Fatalf("read %s: %v", names[0], err)
	}
	return string(body)
}

var (
	seedDistroList = regexp.MustCompile(`split_part\(p\.ecosystem, ':', 1\) IN \(([^)]*)\)`)
	quotedName     = regexp.MustCompile(`'([^']*)'`)
)

// TestFixFirstSeenSeedListsDistros fails when the distros set and the base names
// the migration seeds diverge. The migration seeds a row with no date for every
// distribution fix already stored, and the merge dates the fixes it records
// later. A distro added to the set after the migration ran has stored fixes with
// no row, and the merge would date them when it next sees them. Such a distro
// needs a migration that seeds its stored fixes, and this test must then read
// that migration's list as well.
func TestFixFirstSeenSeedListsDistros(t *testing.T) {
	t.Parallel()
	lists := seedDistroList.FindAllStringSubmatch(fixFirstSeenMigration(t), -1)
	if len(lists) != 1 {
		t.Fatalf("found %d seed distro lists in the migration, want 1", len(lists))
	}
	var seeded []string
	for _, m := range quotedName.FindAllStringSubmatch(lists[0][1], -1) {
		seeded = append(seeded, m[1])
	}
	slices.Sort(seeded)
	want := slices.Sorted(maps.Keys(distros))
	if !slices.Equal(seeded, want) {
		t.Errorf("migration seeds distros %q, want the distros set %q", seeded, want)
	}
}

// TestFixFirstSeenKeyFoldsNames checks that the table's key folds package names
// as the version check index and FoldPackageName do, so two spellings of one
// package share one row.
func TestFixFirstSeenKeyFoldsNames(t *testing.T) {
	t.Parallel()
	want := FoldedNameSQL("ecosystem", "package_name")
	if !strings.Contains(fixFirstSeenMigration(t), want) {
		t.Errorf("cve_fix_first_seen migration does not contain the folded name expression %q", want)
	}
}
