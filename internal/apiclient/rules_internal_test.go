// ABOUTME: Checks the client's object rules against openapi.json: each rule lists exactly its schema's required,
// ABOUTME: nullable and optional members, so a schema change that the rules miss fails here.
package apiclient

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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
	for setName, rules := range map[string]map[string]objectRule{"check": checkRules, "whoami": whoamiRules} {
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
