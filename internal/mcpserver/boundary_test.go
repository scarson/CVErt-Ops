// ABOUTME: Guards that the tool package links no server code: go list -deps of internal/mcpserver
// ABOUTME: holds no store, server, configuration, web or database package; depguard checks direct imports.
package mcpserver

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// deniedPackages are the packages the tool package must not link. Each entry denies that
// package and every package below it, except database/sql, which is denied alone:
// database/sql/driver is allowed because google/uuid imports it.
var deniedPackages = []string{
	"github.com/scarson/cvert-ops/internal/api",
	"github.com/scarson/cvert-ops/internal/store",
	"github.com/scarson/cvert-ops/internal/config",
	"github.com/scarson/cvert-ops/internal/merge",
	"github.com/scarson/cvert-ops/web",
	"github.com/jackc/pgx",
}

const deniedExactPackage = "database/sql"

// deniedBy returns the denied entry that pkg falls under, or "" when pkg is allowed.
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

func TestDependencyBoundary(t *testing.T) {
	t.Parallel()

	t.Run("denied entries cover the packages below them only", func(t *testing.T) {
		t.Parallel()
		cases := map[string]bool{
			"github.com/scarson/cvert-ops/internal/api":             true,
			"github.com/scarson/cvert-ops/internal/api/sub":         true,
			"github.com/scarson/cvert-ops/internal/apiclient":       false,
			"github.com/scarson/cvert-ops/internal/apiclient/gen":   false,
			"github.com/scarson/cvert-ops/internal/store/generated": true,
			"github.com/scarson/cvert-ops/internal/storefront":      false,
			"github.com/scarson/cvert-ops/internal/config":          true,
			"github.com/scarson/cvert-ops/web":                      true,
			"github.com/jackc/pgx/v5/pgxpool":                       true,
			"database/sql":                                          true,
			"database/sql/driver":                                   false,
		}
		for pkg, want := range cases {
			if got := deniedBy(pkg) != ""; got != want {
				t.Errorf("deniedBy(%q) denies = %v, want %v", pkg, got, want)
			}
		}
	})

	t.Run("go list -deps reaches no denied package", func(t *testing.T) {
		t.Parallel()
		_, file, _, ok := runtime.Caller(0)
		if !ok {
			t.Fatal("cannot locate this test file")
		}
		cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", ".")
		cmd.Dir = filepath.Dir(file)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("go list -deps: %v\n%s", err, stderr.String())
		}
		pkgs := strings.Fields(stdout.String())
		var sawClient, sawSDK bool
		for _, pkg := range pkgs {
			if d := deniedBy(pkg); d != "" {
				t.Errorf("internal/mcpserver links %s, which is denied by %s", pkg, d)
			}
			sawClient = sawClient || pkg == "github.com/scarson/cvert-ops/internal/apiclient"
			sawSDK = sawSDK || pkg == "github.com/modelcontextprotocol/go-sdk/mcp"
		}
		// The list is the package's real dependency closure, not an empty or wrong one.
		if !sawClient || !sawSDK {
			t.Errorf("go list -deps listed %d packages without the client (%v) or the SDK (%v)", len(pkgs), sawClient, sawSDK)
		}
	})
}
