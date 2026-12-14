// ABOUTME: Tests for the generic ApplyPostFilters function.
// ABOUTME: Validates AND/OR logic, negation, field targeting, and empty filter passthrough.
package dsl

import (
	"regexp"
	"slices"
	"testing"
)

// testTarget is a minimal PostFilterTarget for testing.
type testTarget struct {
	id   string
	desc string
}

func (t testTarget) PostFilterField(field string) string {
	if field == "cve_id" {
		return t.id
	}
	return t.desc
}

func TestApplyPostFilters_EmptyFilters(t *testing.T) {
	candidates := []testTarget{
		{id: "CVE-2024-0001", desc: "buffer overflow in kernel"},
		{id: "CVE-2024-0002", desc: "sql injection in webapp"},
	}
	result := ApplyPostFilters(candidates, nil, LogicAnd)
	if len(result) != 2 {
		t.Fatalf("expected 2 results, got %d", len(result))
	}
}

func TestApplyPostFilters_ANDLogic(t *testing.T) {
	candidates := []testTarget{
		{id: "CVE-2024-0001", desc: "buffer overflow in kernel"},
		{id: "CVE-2024-0002", desc: "buffer overflow in webapp"},
		{id: "CVE-2024-0003", desc: "sql injection in webapp"},
	}
	filters := []PostFilter{
		{Field: "description_primary", Pattern: regexp.MustCompile("buffer")},
		{Field: "description_primary", Pattern: regexp.MustCompile("kernel")},
	}
	result := ApplyPostFilters(candidates, filters, LogicAnd)
	if len(result) != 1 {
		t.Fatalf("expected 1 AND match, got %d", len(result))
	}
	if result[0].PostFilterField("cve_id") != "CVE-2024-0001" {
		t.Fatalf("expected CVE-2024-0001, got %s", result[0].PostFilterField("cve_id"))
	}
}

func TestApplyPostFilters_ORLogic(t *testing.T) {
	candidates := []testTarget{
		{id: "CVE-2024-0001", desc: "buffer overflow in kernel"},
		{id: "CVE-2024-0002", desc: "sql injection in webapp"},
		{id: "CVE-2024-0003", desc: "xss in frontend"},
	}
	filters := []PostFilter{
		{Field: "description_primary", Pattern: regexp.MustCompile("buffer")},
		{Field: "description_primary", Pattern: regexp.MustCompile("injection")},
	}
	result := ApplyPostFilters(candidates, filters, LogicOr)
	if len(result) != 2 {
		t.Fatalf("expected 2 OR matches, got %d", len(result))
	}
}

func TestApplyPostFilters_Negate(t *testing.T) {
	candidates := []testTarget{
		{id: "CVE-2024-0001", desc: "buffer overflow in kernel"},
		{id: "CVE-2024-0002", desc: "sql injection in webapp"},
	}
	filters := []PostFilter{
		{Field: "description_primary", Negate: true, Pattern: regexp.MustCompile("buffer")},
	}
	result := ApplyPostFilters(candidates, filters, LogicAnd)
	if len(result) != 1 {
		t.Fatalf("expected 1 negated match, got %d", len(result))
	}
	if result[0].PostFilterField("cve_id") != "CVE-2024-0002" {
		t.Fatalf("expected CVE-2024-0002, got %s", result[0].PostFilterField("cve_id"))
	}
}

func TestApplyPostFilters_CVEIDField(t *testing.T) {
	candidates := []testTarget{
		{id: "CVE-2024-0001", desc: "buffer overflow"},
		{id: "CVE-2024-0002", desc: "sql injection"},
		{id: "CVE-2025-1234", desc: "xss"},
	}
	filters := []PostFilter{
		{Field: "cve_id", Pattern: regexp.MustCompile("CVE-2024")},
	}
	result := ApplyPostFilters(candidates, filters, LogicAnd)
	if len(result) != 2 {
		t.Fatalf("expected 2 cve_id matches, got %d", len(result))
	}
}

func TestApplyPostFilters_ANDWithNegate(t *testing.T) {
	candidates := []testTarget{
		{id: "CVE-2024-0001", desc: "buffer overflow in kernel"},
		{id: "CVE-2024-0002", desc: "buffer overflow in webapp"},
		{id: "CVE-2024-0003", desc: "sql injection in webapp"},
	}
	filters := []PostFilter{
		{Field: "description_primary", Pattern: regexp.MustCompile("buffer")},
		{Field: "description_primary", Negate: true, Pattern: regexp.MustCompile("kernel")},
	}
	result := ApplyPostFilters(candidates, filters, LogicAnd)
	if len(result) != 1 {
		t.Fatalf("expected 1 match, got %d", len(result))
	}
	if result[0].PostFilterField("cve_id") != "CVE-2024-0002" {
		t.Fatalf("expected CVE-2024-0002, got %s", result[0].PostFilterField("cve_id"))
	}
}

func TestApplyPostFilters_ORNoneMatch(t *testing.T) {
	candidates := []testTarget{
		{id: "CVE-2024-0001", desc: "buffer overflow"},
		{id: "CVE-2024-0002", desc: "sql injection"},
	}
	filters := []PostFilter{
		{Field: "description_primary", Pattern: regexp.MustCompile("xss")},
	}
	result := ApplyPostFilters(candidates, filters, LogicOr)
	if len(result) != 0 {
		t.Fatalf("expected 0 OR matches, got %d", len(result))
	}
}

// TestApplyPostFilters checks filters that name no field, which match the description,
// one case per row: the number of candidates kept and, where a row lists them, which.
func TestApplyPostFilters(t *testing.T) {
	t.Parallel()
	threeApache := []testTarget{
		{id: "CVE-1", desc: "apache http server remote code execution"},
		{id: "CVE-2", desc: "apache tomcat information disclosure"},
		{id: "CVE-3", desc: "windows kernel remote code execution"},
	}
	threeOS := []testTarget{
		{id: "CVE-1", desc: "apache http server vulnerability"},
		{id: "CVE-2", desc: "windows kernel flaw"},
		{id: "CVE-3", desc: "linux privilege escalation"},
	}
	match := func(pattern string) PostFilter { return PostFilter{Pattern: regexp.MustCompile(pattern)} }
	exclude := func(pattern string) PostFilter { return PostFilter{Negate: true, Pattern: regexp.MustCompile(pattern)} }
	tests := []struct {
		name       string
		candidates []testTarget
		filters    []PostFilter
		logic      Logic
		wantCount  int
		wantIDs    []string // when non-nil, the IDs kept, in any order
	}{
		{name: "NoFilters", logic: LogicAnd, wantCount: 2,
			candidates: []testTarget{{id: "CVE-1", desc: "apache server"}, {id: "CVE-2", desc: "windows kernel"}}},
		// Negate excludes the candidates that match.
		{name: "RegexNegate", logic: LogicAnd, wantCount: 1, wantIDs: []string{"CVE-2"},
			candidates: []testTarget{
				{id: "CVE-1", desc: "apache http server vulnerability"},
				{id: "CVE-2", desc: "windows kernel flaw"},
				{id: "CVE-3", desc: "apache tomcat rce"},
			},
			filters: []PostFilter{exclude("apache")}},
		// Both filters must match: "apache" and "remote".
		{name: "MultipleFiltersAND", candidates: threeApache, logic: LogicAnd, wantCount: 1, wantIDs: []string{"CVE-1"},
			filters: []PostFilter{match("apache"), match("remote")}},
		// "remote" and not "apache".
		{name: "NegateWithPositive", candidates: threeApache, logic: LogicAnd, wantCount: 1, wantIDs: []string{"CVE-3"},
			filters: []PostFilter{match("remote"), exclude("apache")}},
		{name: "EmptyCandidates", logic: LogicAnd, wantCount: 0,
			filters: []PostFilter{match("apache")}},
		{name: "NoMatchesReturnsNil", logic: LogicAnd, wantCount: 0,
			candidates: []testTarget{{id: "CVE-1", desc: "windows kernel"}},
			filters:    []PostFilter{match("apache")}},
		// "apache" or "windows".
		{name: "ORLogic", candidates: threeOS, logic: LogicOr, wantCount: 2, wantIDs: []string{"CVE-1", "CVE-2"},
			filters: []PostFilter{match("apache"), match("windows")}},
		// Not "apache" or "linux": CVE-2 and CVE-3 do not match "apache", and CVE-3 matches "linux".
		{name: "ORLogicNegate", candidates: threeOS, logic: LogicOr, wantCount: 2, wantIDs: []string{"CVE-2", "CVE-3"},
			filters: []PostFilter{exclude("apache"), match("linux")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result := ApplyPostFilters(tc.candidates, tc.filters, tc.logic)
			if len(result) != tc.wantCount {
				t.Fatalf("kept %d candidates, want %d: %+v", len(result), tc.wantCount, result)
			}
			if tc.wantIDs == nil {
				return
			}
			var got []string
			for _, r := range result {
				got = append(got, r.PostFilterField("cve_id"))
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.wantIDs) {
				t.Errorf("kept %v, want %v", got, tc.wantIDs)
			}
		})
	}
}
