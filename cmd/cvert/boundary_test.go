// ABOUTME: Guards that the cvert binary links no server code: go list -deps of ./cmd/cvert holds no denied package.
// ABOUTME: depguard in .golangci.yml checks direct imports; this test also catches packages reached through other packages.
package main

import (
	"bytes"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// deniedPackages are the packages the command line must not link, as in the
// generated client's boundary test (internal/apiclient/gen/boundary_test.go).
// Each entry denies that package and every package below it, except
// database/sql, which is denied alone: database/sql/driver is allowed because
// google/uuid imports it.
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

// TestCLILinksNoServerPackage lists every package the non-test files of
// cmd/cvert link and fails on any denied one. web is among them, so the binary
// also builds in a checkout that has no web/dist.
func TestCLILinksNoServerPackage(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", ".")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -deps ./cmd/cvert: %v\n%s", err, stderr.String())
	}
	pkgs := strings.Fields(stdout.String())
	if !slices.Contains(pkgs, "github.com/scarson/cvert-ops/internal/apiclient") {
		t.Fatalf("go list -deps ./cmd/cvert does not list internal/apiclient; listed: %v", pkgs)
	}
	for _, pkg := range pkgs {
		if d := deniedBy(pkg); d != "" {
			t.Errorf("cmd/cvert links %s, which is denied by %s", pkg, d)
		}
	}
}
