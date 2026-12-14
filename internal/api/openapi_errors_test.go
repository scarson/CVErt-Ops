// ABOUTME: Checks the declared error responses in the served spec against operationErrorResponses,
// ABOUTME: and that every problem type the table names is a urn:cvert:error constant of this package.
package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// agentClientOperations are the operations the generated API client keeps. Each one
// declares its error statuses.
var agentClientOperations = []string{
	"whoami", "list-cves", "get-cve", "get-cve-sources", "get-cve-fix-status", "check-components",
	"list-alert-events", "list-alert-rules", "validate-alert-rule", "dry-run-unsaved-alert-rule",
	"dry-run-alert-rule", "list-watchlists", "get-watchlist", "list-watchlist-items",
	"create-watchlist-item", "replace-watchlist-items", "replace-watchlist-cve-items", "delete-watchlist-item",
}

// problemTypePattern matches a problem type URI in text.
var problemTypePattern = regexp.MustCompile(`urn:cvert:error:[a-z0-9_-]+`)

// tableProblemTypes returns every problem type the descriptions of operationErrorResponses name.
func tableProblemTypes() []string {
	var types []string
	for _, responses := range operationErrorResponses {
		for _, r := range responses {
			types = append(types, problemTypePattern.FindAllString(r.description, -1)...)
		}
	}
	slices.Sort(types)
	return slices.Compact(types)
}

// problemTypeConstants returns the value of every string constant of this package's non-test
// files whose value is a urn:cvert:error problem type.
func problemTypeConstants(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	found := map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) //nolint:gosec // G304: a file of this package's own directory
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				for _, value := range spec.(*ast.ValueSpec).Values {
					lit, ok := value.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					s, err := strconv.Unquote(lit.Value)
					if err == nil && strings.HasPrefix(s, "urn:cvert:error:") {
						found[s] = true
					}
				}
			}
		}
	}
	return found
}

// TestOpenAPIErrorResponses_DeclaredStatuses checks that each operation the generated client
// keeps declares exactly the error statuses of its operationErrorResponses entry, besides its
// success statuses and default, each with the problem schema, and Retry-After where the table
// says the status sends it.
func TestOpenAPIErrorResponses_DeclaredStatuses(t *testing.T) {
	t.Parallel()
	listed := slices.Sorted(func(yield func(string) bool) {
		for id := range operationErrorResponses {
			if !yield(id) {
				return
			}
		}
	})
	if want := slices.Sorted(slices.Values(agentClientOperations)); !slices.Equal(listed, want) {
		t.Errorf("operationErrorResponses lists %v, want the client's operations %v", listed, want)
	}

	operations := map[string]map[string]any{}
	for _, item := range buildOpenAPISpec(t)["paths"].(map[string]any) {
		for _, raw := range item.(map[string]any) {
			op := raw.(map[string]any)
			if id, _ := op["operationId"].(string); id != "" {
				operations[id] = op
			}
		}
	}

	for _, id := range agentClientOperations {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			op, ok := operations[id]
			if !ok {
				t.Fatalf("operation %s is not in the spec", id)
			}
			responses := op["responses"].(map[string]any)
			if _, ok := responses["default"]; !ok {
				t.Error("no default response")
			}
			var declared []int
			for key := range responses {
				if status, err := strconv.Atoi(key); err == nil && status >= 400 {
					declared = append(declared, status)
				}
			}
			slices.Sort(declared)
			var want []int
			for _, r := range operationErrorResponses[id] {
				want = append(want, r.status)
			}
			slices.Sort(want)
			if !slices.Equal(declared, want) {
				t.Errorf("declared error statuses %v, want %v", declared, want)
			}
			for _, r := range operationErrorResponses[id] {
				resp, ok := responses[strconv.Itoa(r.status)].(map[string]any)
				if !ok {
					continue
				}
				if desc, _ := resp["description"].(string); desc != r.description {
					t.Errorf("%d: description %q, want the table's %q", r.status, desc, r.description)
				}
				content, _ := resp["content"].(map[string]any)
				problem, _ := content["application/problem+json"].(map[string]any)
				schema, _ := problem["schema"].(map[string]any)
				if schema["$ref"] != "#/components/schemas/ErrorModel" {
					t.Errorf("%d: content %v, want application/problem+json with the ErrorModel schema", r.status, content)
				}
				headers, _ := resp["headers"].(map[string]any)
				if _, has := headers["Retry-After"]; has != r.retryAfter {
					t.Errorf("%d: Retry-After declared = %v, want %v", r.status, has, r.retryAfter)
				}
			}
		})
	}
}

// TestOpenAPIErrorResponses_EmptyCVEIDDeclared sends the two CVE sub-resource reads with an
// empty CVE ID path segment (/cves//sources), which the router matches to the operation with
// an empty cve_id, as an authenticated caller, and checks that the server refuses it with a
// problem whose status the operation declares.
func TestOpenAPIErrorResponses_EmptyCVEIDDeclared(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	responses := map[string]map[string]any{}
	for _, item := range buildOpenAPISpec(t)["paths"].(map[string]any) {
		for _, raw := range item.(map[string]any) {
			op := raw.(map[string]any)
			if id, _ := op["operationId"].(string); id != "" {
				responses[id], _ = op["responses"].(map[string]any)
			}
		}
	}
	for _, tc := range []struct{ operation, path string }{
		{"get-cve-sources", "/api/v1/cves//sources"},
		{"get-cve-fix-status", "/api/v1/cves//fix-status"},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			status, body := getCVEJSON(t, ts, token, tc.path)
			t.Logf("GET %s answered %d: %s", tc.path, status, body)
			if status != http.StatusUnprocessableEntity {
				t.Errorf("GET %s: status %d, want 422 for the empty cve_id", tc.path, status)
			}
			if _, declared := responses[tc.operation][strconv.Itoa(status)]; !declared {
				t.Errorf("%s answers %d for an empty cve_id, which the operation does not declare", tc.operation, status)
			}
		})
	}
}

// TestOpenAPIErrorResponses_ProblemTypesExist checks that every problem type the declared
// error responses name is the value of a urn:cvert:error constant of this package, so a
// description cannot promise a type no handler sends.
func TestOpenAPIErrorResponses_ProblemTypesExist(t *testing.T) {
	t.Parallel()
	constants := problemTypeConstants(t)
	if len(constants) == 0 {
		t.Fatal("found no urn:cvert:error constants in the package")
	}
	named := tableProblemTypes()
	if len(named) == 0 {
		t.Fatal("operationErrorResponses names no problem type")
	}
	for _, problemType := range named {
		if !constants[problemType] {
			t.Errorf("operationErrorResponses names %s, which no constant of the package holds", problemType)
		}
	}
}
