// ABOUTME: Guards the generator configuration's operation list: unique, each in openapi.json once, and exactly the agreed eighteen.
// ABOUTME: The eighteen are written out here a second time so a configuration that loses a valid ID fails.
package gen_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.yaml.in/yaml/v4"
)

// agentOperationIDs are the operations the API client wrapper calls.
var agentOperationIDs = []string{
	"whoami",
	"list-cves",
	"get-cve",
	"get-cve-sources",
	"get-cve-fix-status",
	"check-components",
	"list-alert-events",
	"list-alert-rules",
	"validate-alert-rule",
	"dry-run-unsaved-alert-rule",
	"dry-run-alert-rule",
	"list-watchlists",
	"get-watchlist",
	"list-watchlist-items",
	"create-watchlist-item",
	"replace-watchlist-items",
	"replace-watchlist-cve-items",
	"delete-watchlist-item",
}

func TestConfiguredOperationIDs(t *testing.T) {
	raw, err := os.ReadFile("oapi-codegen.yaml")
	if err != nil {
		t.Fatalf("read oapi-codegen.yaml: %v", err)
	}
	var cfg struct {
		OutputOptions struct {
			IncludeOperationIDs []string `yaml:"include-operation-ids"`
		} `yaml:"output-options"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse oapi-codegen.yaml: %v", err)
	}
	configured := cfg.OutputOptions.IncludeOperationIDs

	seen := map[string]int{}
	for _, id := range configured {
		seen[id]++
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("operation ID %q is configured %d times", id, n)
		}
	}

	inSpec := specOperationIDCounts(t)
	for _, id := range configured {
		if n := inSpec[id]; n != 1 {
			t.Errorf("configured operation ID %q is used by %d operations in openapi.json, want 1", id, n)
		}
	}

	got := slices.Sorted(slices.Values(configured))
	want := slices.Sorted(slices.Values(agentOperationIDs))
	if !slices.Equal(got, want) {
		t.Errorf("configured operation IDs differ from the agreed list\n configured: %v\n agreed:     %v", got, want)
	}
}

// specOperationIDCounts counts how many operations in openapi.json carry each
// operation ID.
func specOperationIDCounts(t *testing.T) map[string]int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "openapi.json"))
	if err != nil {
		t.Fatalf("read openapi.json: %v", err)
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse openapi.json: %v", err)
	}
	methods := []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
	counts := map[string]int{}
	for path, item := range doc.Paths {
		for method, op := range item {
			if !slices.Contains(methods, method) {
				continue
			}
			var o struct {
				OperationID string `json:"operationId"`
			}
			if err := json.Unmarshal(op, &o); err != nil {
				t.Fatalf("parse %s %s: %v", method, path, err)
			}
			counts[o.OperationID]++
		}
	}
	return counts
}
