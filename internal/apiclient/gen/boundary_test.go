// ABOUTME: Guards that the API client packages link no server code: go list -deps of internal/apiclient/... holds no denied package.
// ABOUTME: depguard in .golangci.yml checks direct imports; this test also catches packages reached through other packages.
package gen_test

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

// deniedPackages are the packages the API client must not link. Each entry
// denies that package and every package below it, except database/sql, which
// is denied alone: database/sql/driver is allowed because google/uuid imports
// it.
var deniedPackages = []string{
	"github.com/scarson/cvert-ops/internal/api",
	"github.com/scarson/cvert-ops/internal/store",
	"github.com/scarson/cvert-ops/internal/config",
	"github.com/scarson/cvert-ops/internal/merge",
	"github.com/scarson/cvert-ops/web",
	"github.com/jackc/pgx",
}

const deniedExactPackage = "database/sql"

// deniedBy returns the denied entry that pkg falls under, or "" when pkg is
// allowed.
func deniedBy(pkg string) string {
	if pkg == deniedExactPackage {
		return deniedExactPackage
	}
	for _, d := range deniedPackages {
		if pkg == d || strings.HasPrefix(pkg, d+"/") {
			return d
		}
	}
	return ""
}

func TestDeniedByMatchesPackagesBelowEachEntry(t *testing.T) {
	cases := map[string]bool{
		"github.com/scarson/cvert-ops/internal/api":              true,
		"github.com/scarson/cvert-ops/internal/api/middleware":   true,
		"github.com/scarson/cvert-ops/internal/store":            true,
		"github.com/scarson/cvert-ops/internal/store/generated":  true,
		"github.com/scarson/cvert-ops/internal/config":           true,
		"github.com/scarson/cvert-ops/internal/merge":            true,
		"github.com/scarson/cvert-ops/web":                       true,
		"github.com/jackc/pgx/v5":                                true,
		"github.com/jackc/pgx/v5/pgxpool":                        true,
		"database/sql":                                           true,
		"database/sql/driver":                                    false,
		"github.com/scarson/cvert-ops/internal/apiclient":        false,
		"github.com/scarson/cvert-ops/internal/apiclient/gen":    false,
		"github.com/oapi-codegen/runtime":                        false,
		"github.com/scarson/cvert-ops/internal/storefront-other": false,
	}
	for pkg, want := range cases {
		if got := deniedBy(pkg) != ""; got != want {
			t.Errorf("deniedBy(%q) denies = %v, want %v", pkg, got, want)
		}
	}
}

// TestAPIClientLinksNoServerPackage lists every package the non-test files of
// internal/apiclient/... link and fails on any denied one.
func TestAPIClientLinksNoServerPackage(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "./internal/apiclient/...")
	cmd.Dir = repoRoot(t)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -deps ./internal/apiclient/...: %v\n%s", err, stderr.String())
	}
	pkgs := strings.Fields(stdout.String())
	if len(pkgs) == 0 {
		t.Fatal("go list -deps ./internal/apiclient/... listed no packages")
	}
	for _, pkg := range pkgs {
		if d := deniedBy(pkg); d != "" {
			t.Errorf("internal/apiclient/... links %s, which is denied by %s", pkg, d)
		}
	}
}
