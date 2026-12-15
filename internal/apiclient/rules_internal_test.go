// ABOUTME: Checks the client's object rules against openapi.json: each rule lists exactly its schema's required,
// ABOUTME: nullable and optional members, so a schema change that the rules miss fails here.
package apiclient

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestObjectRulesMatchOpenAPI(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(internalRepoRoot(t), "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Type       json.RawMessage            `json:"type"`
				Required   []string                   `json:"required"`
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	schemas := doc.Components.Schemas
	typeIsNullable := func(t json.RawMessage) bool {
		var list []string
		return json.Unmarshal(t, &list) == nil && slices.Contains(list, "null")
	}
	nullable := func(prop json.RawMessage) bool {
		var p struct {
			Type json.RawMessage `json:"type"`
			Ref  string          `json:"$ref"`
		}
		_ = json.Unmarshal(prop, &p)
		if typeIsNullable(p.Type) {
			return true
		}
		if name, ok := strings.CutPrefix(p.Ref, "#/components/schemas/"); ok {
			return typeIsNullable(schemas[name].Type)
		}
		return false
	}
	for setName, rules := range map[string]map[string]objectRule{"check": checkRules, "whoami": whoamiRules,
		"alert events": alertEventRules, "watchlists": watchlistRules, "watchlist items": watchlistItemRules,
		"added watchlist item": watchlistItemRule, "watchlist replace counts": watchlistItemsReplacedRule,
		"alert rule pages": alertRuleListRules, "rule validations": validateRuleRules, "dry-runs": dryRunRules} {
		for pattern, rule := range rules {
			s, ok := schemas[rule.schema]
			if !ok {
				t.Errorf("%s rule %q names schema %s, which openapi.json does not have", setName, pattern, rule.schema)
				continue
			}
			var wantNullable, wantOptional []string
			for name, prop := range s.Properties {
				switch {
				case !slices.Contains(s.Required, name):
					wantOptional = append(wantOptional, name)
				case nullable(prop):
					wantNullable = append(wantNullable, name)
				}
			}
			for _, cmp := range []struct {
				what      string
				got, want []string
			}{
				{"required", rule.required, s.Required},
				{"nullable", rule.nullable, wantNullable},
				{"optional", rule.optional, wantOptional},
			} {
				got, want := slices.Sorted(slices.Values(cmp.got)), slices.Sorted(slices.Values(cmp.want))
				if !slices.Equal(got, want) {
					t.Errorf("%s rule %q (%s) %s = %v, openapi.json has %v", setName, pattern, rule.schema, cmp.what, got, want)
				}
			}
		}
	}
}

func internalRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "openapi.json")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no directory above the test holds openapi.json")
		}
		dir = parent
	}
}

// TestCheckListLimitsMatchServer reads the server's listing limits from
// internal/check/evaluate.go, where they are unexported constants, and fails
// when the client's copies differ.
func TestCheckListLimitsMatchServer(t *testing.T) {
	path := filepath.Join(internalRepoRoot(t), "internal", "check", "evaluate.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	server := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); ok {
			for i, name := range spec.Names {
				if i >= len(spec.Values) {
					continue
				}
				if lit, ok := spec.Values[i].(*ast.BasicLit); ok {
					server[name.Name] = lit.Value
				}
			}
		}
		return true
	})
	for serverName, ours := range map[string]int{"maxListedAdvisories": maxAdvisoriesPerItem, "maxMatchedRanges": maxMatchedRangesPerAdvisory} {
		if got := server[serverName]; got != strconv.Itoa(ours) {
			t.Errorf("internal/check/evaluate.go has %s = %q; the client's copy is %d", serverName, got, ours)
		}
	}
	if checkArrayLimits["results[].advisories"] != maxAdvisoriesPerItem || checkArrayLimits["results[].advisories[].matched_ranges"] != maxMatchedRangesPerAdvisory {
		t.Errorf("checkArrayLimits = %v does not use the copied limits", checkArrayLimits)
	}
}

// TestCheckTargetRecordsLimitMatchesSpec compares the shape pass's bound on a
// target block's records with the maxItems openapi.json declares for them,
// which the server derives from its tracker prefix list.
func TestCheckTargetRecordsLimitMatchesSpec(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(internalRepoRoot(t), "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					MaxItems *int `json:"maxItems"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	spec := doc.Components.Schemas["CheckTarget"].Properties["records"].MaxItems
	if spec == nil {
		t.Fatal("openapi.json declares no maxItems for CheckTarget.records")
	}
	if got, ok := checkArrayLimits["results[].target.records"]; !ok || got != *spec {
		t.Errorf("checkArrayLimits[results[].target.records] = %d (set %v); openapi.json CheckTarget.records maxItems = %d", got, ok, *spec)
	}
}

// TestCheckTrackerPrefixesMatchServer reads distroCVEPrefixes from
// internal/check/advisory.go, the prefixes whose records name the CVE inside
// their ID, and fails when the client's copy differs.
func TestCheckTrackerPrefixesMatchServer(t *testing.T) {
	path := filepath.Join(internalRepoRoot(t), "internal", "check", "advisory.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var server []string
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "distroCVEPrefixes" || len(spec.Values) != 1 {
			return true
		}
		lit, ok := spec.Values[0].(*ast.CompositeLit)
		if !ok {
			t.Fatalf("distroCVEPrefixes is not a composite literal")
		}
		found = true
		for _, elt := range lit.Elts {
			b, ok := elt.(*ast.BasicLit)
			if !ok {
				t.Fatalf("distroCVEPrefixes holds %T, not a string literal", elt)
			}
			s, err := strconv.Unquote(b.Value)
			if err != nil {
				t.Fatal(err)
			}
			server = append(server, s)
		}
		return false
	})
	if !found {
		t.Fatal("internal/check/advisory.go has no distroCVEPrefixes")
	}
	if !slices.Equal(server, checkTrackerPrefixes) {
		t.Errorf("internal/check/advisory.go has distroCVEPrefixes %q; the client's copy is %q", server, checkTrackerPrefixes)
	}
}

// TestCheckPriorityTiersMatchServer reads priorityOrder, and the constants it
// lists, from internal/check/priority.go, and fails when the client's copy of
// the tier order differs.
func TestCheckPriorityTiersMatchServer(t *testing.T) {
	path := filepath.Join(internalRepoRoot(t), "internal", "check", "priority.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]string{}
	var order []ast.Expr
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if i >= len(spec.Values) {
				continue
			}
			switch v := spec.Values[i].(type) {
			case *ast.BasicLit:
				if s, err := strconv.Unquote(v.Value); err == nil {
					consts[name.Name] = s
				}
			case *ast.CompositeLit:
				if name.Name == "priorityOrder" {
					order = v.Elts
				}
			}
		}
		return true
	})
	var server []string
	for _, elt := range order {
		id, ok := elt.(*ast.Ident)
		if !ok {
			t.Fatalf("priorityOrder holds %T, not a constant name", elt)
		}
		server = append(server, consts[id.Name])
	}
	if len(server) == 0 || !slices.Equal(server, priorityTiers) {
		t.Errorf("internal/check/priority.go has priorityOrder %q; the client's copy is %q", server, priorityTiers)
	}
}
